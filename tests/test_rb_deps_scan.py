"""The `deps` result in a whole scan: when it runs, what it says, and that each thing is reported once."""
from contextlib import redirect_stdout
import io
import json

from core.report import print_console, write_json
from core.html_report import render_html
from enumerator import enumerate_target

LOCKED = ('GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nDEPENDENCIES\n  rack\n')
SRC = 'source "https://rubygems.org"\n'


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _by_framework(results):
    return {r.framework: r for r in results if r.language == "ruby"}


def _ids(result):
    return [f.check_id for f in result.findings]


def test_deps_runs_next_to_a_framework_and_reports_once(tmp_path):
    _w(tmp_path, "Gemfile", SRC + 'gem "sinatra"\ngem "rack"\n')
    _w(tmp_path, "Gemfile.lock", LOCKED.replace("  rack\n", "  rack\n  sinatra\n")
       .replace("    rack (2.2.3)\n", "    rack (2.2.3)\n    sinatra (4.1.0)\n"))
    _w(tmp_path, "app.rb", "require 'sinatra'\nget '/' do\n  'x'\nend\n")
    _w(tmp_path, "app/jobs/a_job.rb", "class AJob < ActiveJob::Base\n  def perform; end\nend\n")
    by = _by_framework(enumerate_target(tmp_path))
    assert set(by) == {"config", "deps", "sinatra"}
    assert by["deps"].routes == [] and "RB-SCA-001" in _ids(by["deps"])
    assert not any(i.startswith("RB-SCA") for i in _ids(by["sinatra"]))
    assert [e.handler_name for e in by["sinatra"].entry_points] == ["AJob.perform"]
    assert by["deps"].entry_points == []
    finding = next(f for f in by["deps"].findings if f.check_id == "RB-SCA-001")
    assert finding.owasp["2025"].startswith("A03") and finding.owasp["2021"].startswith("A06")


def test_every_report_says_how_far_vulnerabilities_were_checked(tmp_path):
    _w(tmp_path, "Gemfile", SRC + 'gem "rack"\n')
    _w(tmp_path, "Gemfile.lock", LOCKED)
    results = enumerate_target(tmp_path)
    note = next(n for n in _by_framework(results)["deps"].notes if "advisories" in n)
    assert "last checked 2026-12-30; not a full check, use --sca" in note
    out = io.StringIO()
    with redirect_stdout(out):
        print_console(results)
    write_json(results, tmp_path / "out.json")
    assert note in out.getvalue()
    assert note in [n for r in json.loads((tmp_path / "out.json").read_text(encoding="utf-8")) for n in r["notes"]]
    assert "short built-in list of 25 advisories" in render_html(results, tmp_path)


def test_without_a_lockfile_the_result_says_not_checked(tmp_path):
    _w(tmp_path, "Gemfile", SRC + 'gem "rack"\n')
    notes = " ".join(_by_framework(enumerate_target(tmp_path))["deps"].notes)
    assert "known vulnerabilities were not checked" in notes and "no lockfile" in notes


def test_project_without_a_framework_is_still_reported_as_not_analysed(tmp_path):
    _w(tmp_path, "Gemfile", SRC)
    _w(tmp_path, "lib/a.rb", "puts 1\n")
    by = _by_framework(enumerate_target(tmp_path))
    assert set(by) == {"config", "deps", "unsupported"} and _ids(by["unsupported"]) == ["LANG-COV-001"]
    assert any("advisories" in n or "not checked" in n for n in by["deps"].notes)


def test_gemfile_gaps_are_shown(tmp_path):
    _w(tmp_path, "Gemfile", SRC + "load_more\n")
    results = enumerate_target(tmp_path)
    assert any("load_more" in g[2] for r in results for g in r.analysis_gaps)


def test_a_crash_in_the_rules_is_a_gap_and_says_not_checked(tmp_path, monkeypatch):
    from languages.ruby.engine import rules_sca

    def boom(*_a):
        raise ValueError("x")

    monkeypatch.setattr(rules_sca, "check", boom)
    _w(tmp_path, "Gemfile", SRC)
    by = _by_framework(enumerate_target(tmp_path))
    assert any("dependency rules failed" in g[2] for r in by.values() for g in r.analysis_gaps)
    assert any("were not checked" in n for n in by["deps"].notes)
