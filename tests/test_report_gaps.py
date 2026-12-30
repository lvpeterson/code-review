import json

from core.html_report import render_html
from core.models import Route, ScanResult
from core.report import print_console, write_json


def test_gaps_default_empty():
    assert ScanResult(language="ruby", framework="rails").analysis_gaps == []


def test_json_has_gaps(tmp_path):
    r = ScanResult(language="ruby", framework="rails", analysis_gaps=[("config/routes.rb", 4, "loop over routes")])
    write_json([r], tmp_path / "o.json")
    assert json.loads((tmp_path / "o.json").read_text())[0]["analysis_gaps"] == [["config/routes.rb", 4, "loop over routes"]]


def test_console_unknown_auth_is_question_mark(capsys):
    route = Route(path="/x", methods=["GET"], handler_name="x#show", file="config/routes.rb", line=2,
                  meta={"auth": {"state": "unknown"}})
    print_console([ScanResult(language="ruby", framework="rails", routes=[route])])
    assert "auth=?" in capsys.readouterr().out


def test_console_lists_gaps(capsys):
    gaps = [(f"a{i}.rb", i, "why") for i in range(12)]
    print_console([ScanResult(language="ruby", framework="rails", analysis_gaps=gaps)])
    out = capsys.readouterr().out
    assert "ANALYSIS GAPS: 12" in out and "gap: a0.rb:0 -- why" in out and "... 2 more" in out


def test_html_banner_and_section(tmp_path):
    r = ScanResult(language="ruby", framework="rails", analysis_gaps=[("app/x.rb", 3, "<dyn>")])
    html = render_html([r], tmp_path)
    assert 'class="gaps-banner"' in html and "Analysis gaps (1)" in html and "&lt;dyn&gt;" in html


def test_html_no_banner_without_gaps(tmp_path):
    assert 'class="gaps-banner"' not in render_html([ScanResult(language="ruby", framework="rails")], tmp_path)


def test_console_auth_state_summary(capsys):
    def rt(state, path):
        return Route(path=path, methods=["GET"], handler_name="x#y", file="config/routes.rb", line=1,
                     meta={"auth": {"state": state}})
    routes = [rt("protected", "/a"), rt("protected", "/b"), rt("anonymous", "/c"), rt("unprotected", "/d"),
              rt("unknown", "/e"), rt("unknown", "/f"), rt("unknown", "/g")]
    print_console([ScanResult(language="ruby", framework="rails", routes=routes)])
    assert "auth states: protected 2, anonymous 1, unprotected 1, unknown 3" in capsys.readouterr().out


def test_console_no_auth_summary_without_auth_meta(capsys):
    route = Route(path="/x", methods=["GET"], handler_name="x", file="a.py", line=1)
    print_console([ScanResult(language="python", framework="flask", routes=[route])])
    assert "auth states:" not in capsys.readouterr().out


def test_console_gap_overflow_points_at_reports(capsys):
    gaps = [(f"a{i}.rb", i, "why") for i in range(12)]
    print_console([ScanResult(language="ruby", framework="rails", analysis_gaps=gaps)])
    out = capsys.readouterr().out
    assert "... 2 more" in out and "JSON" in out and "HTML" in out


def test_sarif_run_properties_carry_analysis_gaps():
    from core.sarif_report import build_sarif
    r = ScanResult(language="ruby", framework="rails", analysis_gaps=[("app/x.rb", 3, "dynamic route")])
    props = build_sarif([r])["runs"][0]["properties"]
    assert props["analysis_gaps"] == [{"file": "app/x.rb", "line": 3, "reason": "dynamic route"}]


def test_sarif_without_gaps_has_no_gap_property():
    from core.sarif_report import build_sarif
    run = build_sarif([ScanResult(language="ruby", framework="rails")])["runs"][0]
    assert "analysis_gaps" not in run.get("properties", {})
