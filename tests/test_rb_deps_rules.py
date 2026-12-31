"""RB-SCA-001..005. A synthetic advisory table is used, so the tests do not depend on the bundled one."""
import json
from datetime import date

import pytest

from languages.ruby.engine import rules_sca
from languages.ruby.engine.project import get_project, reset_cache

TODAY = date(2027, 1, 15)
TABLE = {
    "as_of": "2027-01-01",
    "eol": {"rails": {"source": "u", "series": [["6.1", "2024-10-01"], ["7.0", "2025-04-01"], ["8.0", "2027-06-01"]]},
            "ruby": {"source": "u", "series": [["2.7", "2023-03-31"], ["3.0", "2024-04-23"], ["3.3", "2027-03-31"]]}},
    "advisories": [
        {"id": "X-1", "gem": "alpha", "severity": "high", "url": "u1", "summary": "alpha flaw",
         "patched": ["~> 1.2.5", ">= 2.0.1"], "unaffected": ["< 1.0.0"]},
        {"id": "X-2", "gem": "jv", "severity": "high", "url": "u2", "summary": "s", "patched": [">= 2"],
         "unaffected": [], "platform": "java"},
        {"id": "X-3", "gem": "oldruby", "severity": "high", "url": "u3", "summary": "s", "patched": [">= 2"],
         "unaffected": [], "ruby_below": "3.2"},
        {"id": "X-4", "gem": "cond", "severity": "medium", "url": "u4", "summary": "s", "patched": [">= 2"],
         "unaffected": [], "review": "only with a special setting"},
        {"id": "X-5", "gem": "guarded", "severity": "high", "url": "u5", "summary": "s", "patched": [">= 2"],
         "unaffected": [], "mitigated_by": "guard", "needs_gem": "railties"},
        {"id": "X-6", "gem": "actionpack", "severity": "high", "url": "u6", "summary": "s",
         "patched": [">= 7.0.4"], "unaffected": []},
    ],
}


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _lock(specs="", deps="", extra="", remote="https://rubygems.org/"):
    body = "".join(f"    {s}\n" for s in specs.split(";") if s)
    listed = "".join(f"  {d}\n" for d in deps.split(";") if d)
    return f"GEM\n  remote: {remote}\n  specs:\n{body}\nDEPENDENCIES\n{listed}{extra}"


def _run(tmp_path, gemfile=None, lock=None, **files):
    if gemfile is not None:
        _w(tmp_path, "Gemfile", gemfile)
    if lock is not None:
        _w(tmp_path, "Gemfile.lock", lock)
    for name, text in files.items():
        _w(tmp_path, name.replace("__", "."), text)
    reset_cache()
    return rules_sca.check(get_project(tmp_path), TABLE, TODAY)[0]


def _only(findings, rule):
    return [f for f in findings if f.check_id == rule]


SRC = 'source "https://rubygems.org"\n'


# -- SCA-001 -----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("version, hit", [
    ("0.9.0", False), ("1.0.0", True), ("1.2.4", True), ("1.2.5", False), ("1.2.9", False), ("1.3.0", True),
    ("2.0.0", True), ("2.0.1.beta1", True), ("2.0.1", False), ("2.1.0", False), ("1.2.5-x86_64-linux", False),
    ("1.2.4-x86_64-linux", True),
])
def test_locked_version_against_the_ranges(tmp_path, version, hit):
    found = _only(_run(tmp_path, SRC + 'gem "alpha"\n', _lock(f"alpha ({version})", "alpha")), "RB-SCA-001")
    assert bool(found) is hit
    if hit:
        (f,) = found
        assert f.confidence is None and f.file == "Gemfile.lock" and f.line == 4
        assert "X-1" in f.title and "u1" in f.description


def test_transitive_gem_is_checked(tmp_path):
    lock = _lock("alpha (1.0.0);top (1.0);  alpha (>= 1)", "top")
    (f,) = _only(_run(tmp_path, SRC + 'gem "top"\n', lock), "RB-SCA-001")
    assert f.confidence is None


@pytest.mark.parametrize("gemfile, specs, word", [
    ('gem "alpha", group: :test\n', "alpha (1.0.0)", "development or test"),
    ('group :development do\n  gem "top"\nend\n', "alpha (1.0.0);top (1.0);  alpha (>= 1)", "development or test"),
    ('gem "alpha", "~> 2.0"\n', "alpha (1.0.0)", "lockfile"),
    ('load_more\n', "alpha (1.0.0)", "could not be read"),
])
def test_doubts_make_it_review(tmp_path, gemfile, specs, word):
    deps = "alpha" if "top" not in specs else "top"
    if "load_more" in gemfile:
        deps = ""
    (f,) = _only(_run(tmp_path, SRC + gemfile, _lock(specs, deps)), "RB-SCA-001")
    assert f.confidence == "REVIEW" and word in f.description


def test_gem_from_git_is_review(tmp_path):
    lock = ("GIT\n  remote: https://h.test/a.git\n  revision: abc\n  specs:\n    alpha (1.0.0)\n\n"
            "DEPENDENCIES\n  alpha!\n")
    (f,) = _only(_run(tmp_path, SRC + 'gem "alpha", git: "https://h.test/a.git", ref: "abc"\n', lock), "RB-SCA-001")
    assert f.confidence == "REVIEW"


def test_without_a_lockfile_only_a_requirement_with_no_fixed_version(tmp_path):
    found = _only(_run(tmp_path, SRC + 'gem "alpha", "~> 1.1.0"\n'), "RB-SCA-001")
    assert [f.confidence for f in found] == ["REVIEW"] and found[0].file == "Gemfile"
    for harmless in ('gem "alpha"\n', 'gem "alpha", "~> 1.2"\n', 'gem "alpha", ">= 1.0"\n', 'gem "alpha", V\n'):
        assert not _only(_run(tmp_path, SRC + harmless), "RB-SCA-001"), harmless


def test_rails_requirement_stands_for_its_parts(tmp_path):
    (f,) = _only(_run(tmp_path, SRC + 'gem "rails", "~> 7.0.0", "< 7.0.4"\n'), "RB-SCA-001")
    assert "actionpack" in f.title and f.confidence == "REVIEW"


def test_platform_advisory_needs_that_platform(tmp_path):
    assert not _only(_run(tmp_path, SRC, _lock("jv (1.0-x86_64-linux)", "jv")), "RB-SCA-001")
    assert _only(_run(tmp_path, SRC, _lock("jv (1.0-java)", "jv")), "RB-SCA-001")


@pytest.mark.parametrize("ruby, expected", [("3.3.0", []), ("3.1.0", [None]), ("", ["REVIEW"])])
def test_advisory_limited_to_old_ruby(tmp_path, ruby, expected):
    extra = f"\nRUBY VERSION\n   ruby {ruby}p0\n" if ruby else ""
    found = _only(_run(tmp_path, SRC, _lock("oldruby (1.0)", "oldruby", extra)), "RB-SCA-001")
    assert [f.confidence for f in found] == expected


def test_conditional_and_mitigated_advisories_are_review(tmp_path):
    (f,) = _only(_run(tmp_path, SRC, _lock("cond (1.0)", "cond")), "RB-SCA-001")
    assert f.confidence == "REVIEW" and "special setting" in f.description
    (f,) = _only(_run(tmp_path, SRC, _lock("guarded (1.0);railties (8.0.0)", "guarded")), "RB-SCA-001")
    assert f.confidence is None
    (f,) = _only(_run(tmp_path, SRC, _lock("guarded (1.0);guard (1.0);railties (8.0.0)", "guarded")), "RB-SCA-001")
    assert f.confidence == "REVIEW"
    (f,) = _only(_run(tmp_path, SRC, _lock("guarded (1.0)", "guarded")), "RB-SCA-001")
    assert f.confidence == "REVIEW"


# -- SCA-002 -----------------------------------------------------------------------------------------------------------
def test_locked_end_of_life_versions(tmp_path):
    lock = _lock("rails (7.0.8);railties (7.0.8)", "rails", "\nRUBY VERSION\n   ruby 2.7.8p1\n")
    found = _only(_run(tmp_path, SRC + 'gem "rails"\n', lock), "RB-SCA-002")
    assert [f.confidence for f in found] == [None, None]
    text = " ".join(f.title + f.description for f in found)
    assert "2025-04-01" in text and "2023-03-31" in text


@pytest.mark.parametrize("rails, ruby", [("8.0.1", "3.3.1"), ("8.1.0", "3.4.0"), ("9.0.0", "4.0.0")])
def test_supported_versions_are_quiet(tmp_path, rails, ruby):
    lock = _lock(f"railties ({rails})", "railties", f"\nRUBY VERSION\n   ruby {ruby}p1\n")
    assert not _only(_run(tmp_path, SRC, lock), "RB-SCA-002")


def test_end_date_day_itself_is_not_past(tmp_path):
    _w(tmp_path, "Gemfile.lock", _lock("railties (8.0.0)", "railties"))
    reset_cache()
    assert not rules_sca.check(get_project(tmp_path), TABLE, date(2027, 6, 1))[0]


@pytest.mark.parametrize("gemfile, files, expected", [
    ('gem "rails", "~> 7.0.0"\n', {}, ["REVIEW"]),
    ('gem "rails", ">= 7.0"\n', {}, []),
    ('ruby "~> 2.7"\n', {}, ["REVIEW"]),
    ('ruby ">= 2.7"\n', {}, []),
    ('ruby "2.7.8"\n', {}, [None]),
    ("", {".ruby-version": "2.7.8\n"}, [None]),
    ("", {".ruby-version": "jruby-9.4.0.0\n"}, []),
    ('ruby "2.6.0", engine: "jruby"\n', {}, []),
    ('ruby "3.3.0"\n', {".ruby-version": "2.7.8\n"}, ["REVIEW"]),
])
def test_version_known_from_elsewhere(tmp_path, gemfile, files, expected):
    for name, text in files.items():
        _w(tmp_path, name, text)
    found = _only(_run(tmp_path, SRC + gemfile), "RB-SCA-002")
    assert [f.confidence for f in found] == expected


# -- SCA-003 / 005 -----------------------------------------------------------------------------------------------------
def test_plain_http_sources(tmp_path):
    text = ('source "http://rubygems.org"\n'
            'gem "a", git: "git://h.test/a.git", ref: "1"\n'
            'gem "b", git: "http://user:hunter2@h.test/b.git", ref: "1"\n')
    found = _only(_run(tmp_path, text, _lock(deps="a;b", remote="http://rubygems.org/")), "RB-SCA-003")
    assert [(f.line, f.confidence) for f in found] == [(1, None), (2, None), (3, None)]
    assert all("hunter2" not in f.description + f.title for f in found)


def test_http_remote_only_in_the_lockfile(tmp_path):
    (f,) = _only(_run(tmp_path, SRC, _lock(remote="http://gems.test/")), "RB-SCA-003")
    assert f.file == "Gemfile.lock"


def test_https_and_ssh_are_quiet(tmp_path):
    text = SRC + 'gem "a", git: "git@h.test:o/a.git", ref: "1"\ngem "b", github: "o/b", tag: "v1"\n'
    assert not _only(_run(tmp_path, text, _lock(deps="a;b")), "RB-SCA-003")


def test_git_gem_without_ref(tmp_path):
    text = SRC + 'gem "a", github: "o/a"\ngem "b", git: "https://h.test/b.git", branch: "main"\n'
    found = _only(_run(tmp_path, text), "RB-SCA-003")
    assert [(f.line, f.confidence) for f in found] == [(2, "REVIEW"), (3, "REVIEW")]
    lock = ("GIT\n  remote: https://github.com/o/a.git\n  revision: abc\n  specs:\n    a (1.0)\n\n"
            "GIT\n  remote: https://h.test/b.git\n  revision: def\n  specs:\n    b (1.0)\n\n"
            "DEPENDENCIES\n  a!\n  b!\n")
    assert not _only(_run(tmp_path, text, lock), "RB-SCA-003")


def test_two_global_sources(tmp_path):
    two = SRC + 'source "https://gems.corp.test"\n'
    (f,) = _only(_run(tmp_path, two, _lock()), "RB-SCA-005")
    assert f.line == 2 and f.confidence is None
    for harmless in (SRC + 'source "https://rubygems.org/"\n',
                     SRC + 'source "https://gems.corp.test" do\n  gem "a"\nend\n',
                     SRC + 'gem "a", source: "https://gems.corp.test"\n'):
        assert not _only(_run(tmp_path, harmless, _lock(deps="a")), "RB-SCA-005"), harmless
    branch = 'if ENV["X"]\n  source "https://a.test"\nelse\n  source "https://b.test"\nend\n'
    assert [f.confidence for f in _only(_run(tmp_path, branch, _lock()), "RB-SCA-005")] == ["REVIEW"]


# -- SCA-004 -----------------------------------------------------------------------------------------------------------
def test_missing_lockfile_and_missing_gem(tmp_path):
    (f,) = _only(_run(tmp_path, SRC + 'gem "a"\n'), "RB-SCA-004")
    assert f.confidence == "REVIEW" and f.file == "Gemfile"
    text = SRC + 'gem "a"\ngem "b"\ngem "c" if ENV["C"]\ngem "d", platforms: :mingw\n'
    (f,) = _only(_run(tmp_path, text, _lock("a (1.0)", "a;d")), "RB-SCA-004")
    assert f.confidence == "REVIEW" and f.line == 3 and "`b`" in f.description and "`c`" not in f.description


def test_gem_library_is_not_reported(tmp_path):
    assert not _only(_run(tmp_path, SRC + "gemspec\n", None, lib__gemspec=""), "RB-SCA-004")
    assert not _only(_run(tmp_path, SRC + "gemspec\n"), "RB-SCA-004")


def test_lockfile_in_step_is_quiet(tmp_path):
    assert not _run(tmp_path, SRC + 'gem "a"\n', _lock("a (1.0)", "a"))


def test_each_application_is_checked(tmp_path):
    _w(tmp_path, "api/Gemfile", SRC)
    _w(tmp_path, "api/Gemfile.lock", _lock("alpha (1.0.0)", "alpha"))
    _w(tmp_path, "spec/dummy/Gemfile.lock", _lock("alpha (1.0.0)", "alpha"))
    reset_cache()
    found = rules_sca.check(get_project(tmp_path), TABLE, TODAY)[0]
    assert [(f.check_id, f.file) for f in found] == [("RB-SCA-001", "api/Gemfile.lock")]


# -- the bundled table -------------------------------------------------------------------------------------------------
def test_bundled_table_is_complete_and_readable():
    table, notes = rules_sca.load_table()
    assert not notes and 15 <= len(table["advisories"]) <= 30
    raw = json.loads(rules_sca.TABLE_PATH.read_text(encoding="utf-8"))
    assert len(table["advisories"]) == len(raw["advisories"])
    date.fromisoformat(table["as_of"])
    assert len({(r["id"], r["gem"]) for r in table["advisories"]}) == len(table["advisories"])


@pytest.mark.parametrize("gem, version, hit", [
    ("rack", "2.2.13", True), ("rack", "2.2.14", False), ("rack", "3.0.15", True), ("rack", "3.1.14", False),
    ("activerecord", "7.0.3", True), ("activerecord", "7.0.3.1", False), ("activerecord", "6.1.6.1", False),
    ("actionview", "6.0.0.beta2", True), ("actionview", "6.0.0.beta3", False), ("actionpack", "7.1.3", False),
    ("activestorage", "7.0.8", True), ("activestorage", "8.0.2.1", False), ("activestorage", "5.1.7", False),
])
def test_bundled_ranges(gem, version, hit):
    table, _ = rules_sca.load_table()
    assert bool([a for a in table["advisories"] if a["gem"] == gem and rules_sca.affected(a, version)]) is hit


def test_unusable_table_is_reported(tmp_path):
    bad = tmp_path / "t.json"
    bad.write_text("[", encoding="utf-8")
    table, notes = rules_sca.load_table(bad)
    assert table is None and notes


# -- what the result says about the advisory check ----------------------------------------------------------------------
CHECKED = "checked against a short built-in list of 6 advisories, last checked 2027-01-01; not a full check, use --sca"
NOT_CHECKED = "known vulnerabilities were not checked"


def _notes(tmp_path, table=TABLE, **files):
    for name, text in files.items():
        _w(tmp_path, name.replace("__", "."), text)
    reset_cache()
    return rules_sca.check(get_project(tmp_path), table, TODAY)[1]


def test_note_when_the_lockfile_was_checked(tmp_path):
    (note,) = _notes(tmp_path, Gemfile=SRC, Gemfile__lock=_lock("a (1.0)", "a"))
    assert CHECKED in note and NOT_CHECKED not in note


@pytest.mark.parametrize("files, reason", [
    ({"Gemfile": SRC}, "no lockfile"),
    ({"Gemfile": SRC, "Gemfile__lock": "rubbish\n"}, "could not be read"),
    ({"Gemfile": SRC, "Gemfile__lock": _lock()}, "no gem version"),
    ({"a__rb": "puts 1\n"}, "no Gemfile or lockfile"),
])
def test_note_when_nothing_was_checked(tmp_path, files, reason):
    (note,) = _notes(tmp_path, **files)
    assert NOT_CHECKED in note and reason in note and CHECKED not in note and "--sca" in note


@pytest.mark.parametrize("table, reason", [(None, "could not be read"), (dict(TABLE, advisories=[]), "is empty")])
def test_note_without_a_usable_table(tmp_path, table, reason):
    (note,) = _notes(tmp_path, table, Gemfile=SRC, Gemfile__lock=_lock("a (1.0)", "a"))
    assert NOT_CHECKED in note and reason in note and CHECKED not in note


def test_note_names_the_application_that_was_not_checked(tmp_path):
    _w(tmp_path, "api/Gemfile", SRC)
    notes = _notes(tmp_path, Gemfile=SRC, Gemfile__lock=_lock("a (1.0)", "a"))
    assert len(notes) == 2 and CHECKED in notes[0]
    assert NOT_CHECKED in notes[1] and "api/Gemfile" in notes[1]


def test_note_counts_listed_gems_whose_version_could_not_be_read(tmp_path):
    notes = _notes(tmp_path, Gemfile=SRC, Gemfile__lock=_lock("alpha (x.y)", "alpha"))
    assert any(NOT_CHECKED in n and "alpha" in n for n in notes)


# -- review round ------------------------------------------------------------------------------------------------------
def test_bundled_paperclip_range_starts_where_the_adapter_was_added():
    table, _ = rules_sca.load_table()
    row = next(r for r in table["advisories"] if r["id"] == "CVE-2017-0889")
    assert [rules_sca.affected(row, v) for v in ("2.8.0", "3.1.3", "3.1.4", "5.1.0", "5.2.0")] == [
        False, False, True, True, False]


def test_a_lockfile_with_conflict_markers_is_read_on_both_sides_and_noted(tmp_path):
    lock = _lock("beta (1.0);<<<;alpha (1.0.0);===;alpha (1.2.5);>>>;gamma (1.0)", "alpha;beta;gamma")
    for short, mark in (("    <<<", "<<<<<<< HEAD"), ("    ===", "======="), ("    >>>", ">>>>>>> other")):
        lock = lock.replace(short, mark)
    (f,) = _only(_run(tmp_path, SRC + 'gem "alpha"\ngem "beta"\ngem "gamma"\n', lock), "RB-SCA-001")
    assert f.confidence == "REVIEW" and "conflict" in f.description
    assert any("conflict" in g.reason for g in get_project(tmp_path).gaps)
    assert not _only(_run(tmp_path), "RB-SCA-004")      # nothing after the markers is lost


def test_a_folder_with_a_gemspec_is_checked_when_it_is_the_only_one(tmp_path):
    _run(tmp_path, tool__gemspec="")
    (tmp_path / "tool.gemspec").unlink()
    _w(tmp_path, "tool/tool.gemspec", "")
    _w(tmp_path, "tool/Gemfile", SRC + 'gem "alpha"\n')
    _w(tmp_path, "tool/Gemfile.lock", _lock("alpha (1.0.0)", "alpha"))
    (f,) = _only(_run(tmp_path), "RB-SCA-001")
    assert f.file == "tool/Gemfile.lock"


def test_a_series_older_than_the_table_ended_no_later_than_its_first_row(tmp_path):
    (f,) = _only(_run(tmp_path, SRC + 'gem "rails"\n', _lock("rails (5.2.8)", "rails")), "RB-SCA-002")
    assert "no later than 2024-10-01" in f.description
