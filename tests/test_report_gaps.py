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
