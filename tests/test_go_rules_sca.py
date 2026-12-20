"""GO-SCA-001..004 over a small table that the tests write themselves: no test here reads the bundled table."""
import json
from datetime import date
from pathlib import Path

import pytest

from languages.go import buildfiles, rules_sca
from languages.go.facts import load_facts
from languages.go.model import GoModel

FACTS = Path(__file__).parent / "fixtures" / "go" / "facts" / "watch_inventory.json"

TABLE = {
    "as_of": "2026-12-01",
    "modules": [
        {"module": "example.org/lib", "advisory": "GO-A-1", "cve": "CVE-1", "url": "https://pkg.go.dev/vuln/GO-A-1",
         "affected": ">=1.0.0 <1.4.2", "fixed": "1.4.2", "severity": "high", "summary": "first flaw"},
        {"module": "example.org/lib", "advisory": "GO-A-2", "cve": "CVE-2", "url": "https://pkg.go.dev/vuln/GO-A-2",
         "affected": ">=1.2.0 <1.6.0 || >=2.0.0 <2.1.0", "fixed": "1.6.0", "severity": "medium", "summary": "second flaw"},
        {"module": "example.org/pseudo", "advisory": "GO-B-1", "cve": "", "url": "https://pkg.go.dev/vuln/GO-B-1",
         "affected": "<0.0.0-20220315000000-aaaaaaaaaaaa", "fixed": "0.0.0-20220315000000-aaaaaaaaaaaa", "severity": "low",
         "summary": "old snapshot"},
        {"module": "example.org/nofix", "advisory": "GO-C-1", "cve": "", "url": "https://pkg.go.dev/vuln/GO-C-1",
         "affected": ">=0.0.0-0", "fixed": "", "severity": "critical", "summary": "never fixed"},
        {"module": "example.org/unrated", "advisory": "GO-E-1", "cve": "", "ghsa": "GHSA-aaaa-bbbb-cccc", "rated": False,
         "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "affected": "<1.0.0-rc.1", "fixed": "1.0.0-rc.1",
         "severity": "medium", "summary": "no rating"},
        {"module": "example.org/fork", "advisory": "GO-D-1", "cve": "", "url": "https://pkg.go.dev/vuln/GO-D-1",
         "affected": "<2.0.0", "fixed": "2.0.0", "severity": "medium", "summary": "fork flaw"},
    ],
    "unmaintained": [{"module": "example.org/dead", "url": "https://github.com/advisories/GHSA-x", "summary": "archived", "use": "example.org/live", "severity": "high"},
                     {"module": "example.org/dead2", "url": "https://github.com/advisories/GHSA-y", "summary": "archived", "use": ""}],
    "go_releases": [
        {"version": "1.19", "eol": "2023-09-06", "source": "https://go.dev/doc/devel/release"},
        {"version": "1.20", "eol": "2024-02-06", "source": "https://go.dev/doc/devel/release"},
        {"version": "1.21", "eol": "2024-08-13", "source": "https://go.dev/doc/devel/release"},
        {"version": "1.25", "source": "https://go.dev/doc/devel/release"},
    ],
}


@pytest.fixture(autouse=True)
def _env(tmp_path_factory, monkeypatch):
    p = tmp_path_factory.mktemp("table") / "t.json"
    p.write_text(json.dumps(TABLE), encoding="utf-8")
    monkeypatch.setattr(rules_sca, "TABLE_PATH", p)
    monkeypatch.setattr(rules_sca, "_today", lambda: date(2026, 12, 20))


def _w(root, rel, text):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="")


def _model(root, degraded=None):
    return GoModel(root=Path(root), facts=load_facts(json.loads(FACTS.read_text(encoding="utf-8"))), degraded=degraded)


def _run(root, rule=None, degraded=None):
    fs = rules_sca.check_project(_model(root, degraded))
    return [f for f in fs if rule is None or f.check_id == rule]


def _mod(tmp_path, go="1.25", requires=(), extra="", sum_=None):
    body = f"module example.com/app\n\ngo {go}\n\nrequire (\n" + "".join(f"\t{p} {v}\n" for p, v in requires) + ")\n" + extra
    _w(tmp_path, "go.mod", body)
    if sum_ is not None:
        _w(tmp_path, "go.sum", sum_)


# -- version order -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rng,ver,want", [
    (">=1.0.0 <1.4.2", "v1.4.1", True), (">=1.0.0 <1.4.2", "v1.4.2", False), (">=1.0.0 <1.4.2", "v0.9.9", False),
    (">=1.0.0 <1.4.2", "v1.0.0", True),
    ("<1.4.2", "v1.4.2-rc.1", True),                        # a prerelease is below its release
    ("<1.4.2", "v1.4.1-0.20220101000000-abcdef123456", True),
    ("<1.4.2", "v1.4.2-0.20220101000000-abcdef123456", True),   # a pseudo version after 1.4.1 is below 1.4.2
    (">=1.4.2", "v1.4.2-0.20220101000000-abcdef123456", False),
    ("<0.0.0-20220315000000-aaaaaaaaaaaa", "v0.0.0-20220314234659-1baeb1ce4c0b", True),
    ("<0.0.0-20220315000000-aaaaaaaaaaaa", "v0.0.0-20220315000000-aaaaaaaaaaaa", False),
    ("<0.0.0-20220315000000-aaaaaaaaaaaa", "v0.0.0-20230101000000-bbbbbbbbbbbb", False),
    ("<2.0.0", "v2.0.0+incompatible", False), ("<2.0.1", "v2.0.0+incompatible", True),
    ("<1.0.0 || >=2.0.0 <2.1.0", "v2.0.5", True), ("<1.0.0 || >=2.0.0 <2.1.0", "v1.5.0", False),
    (">= 1.0.0 < 2.0.0", "v1.5.0", True), ("=1.2.3", "v1.2.3", True), ("<1.10.0", "v1.9.0", True), ("<1.9.0", "v1.10.0", False),
    (">=0.0.0", "v0.0.0", True),
])
def test_version_in_edges(rng, ver, want):
    assert rules_sca.version_in(rng, ver) is want


@pytest.mark.parametrize("ver", ["", "latest", "v1", "v1.2", "1.2.x", "master"])
def test_version_in_unparsable_version_is_none(ver):
    assert rules_sca.version_in("<2.0.0", ver) is None


def test_go_version_order():
    key = rules_sca.go_version_key
    assert key("1.21rc1") < key("1.21.0")
    assert key("1.21") < key("1.21rc1")
    assert key("1.9") < key("1.10")
    assert key("1.21.3") < key("1.21.10")
    assert key("1.21beta1") < key("1.21rc1")
    assert key("go") is None and key("1.x") is None


# -- GO-SCA-001 --------------------------------------------------------------------------------------------------------
def test_sca001_require_is_definite_and_lists_every_hit(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0"), ("example.org/other", "v1.0.0")])
    fs = _run(tmp_path, "GO-SCA-001")
    assert len(fs) == 1
    f = fs[0]
    assert f.confidence is None and f.severity == "high" and f.file == "go.mod" and f.line == 6
    assert "GO-A-1" in f.description and "GO-A-2" in f.description and "1.6.0" in f.description
    assert "https://pkg.go.dev/vuln/GO-A-1" in f.description


def test_sca001_one_advisory_only_and_fixed_version(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.1.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert "GO-A-1" in f.description and "GO-A-2" not in f.description and "1.4.2" in f.description


def test_sca001_fixed_version_is_outside_the_range(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.6.0"), ("example.org/pseudo", "v0.0.0-20220315000000-aaaaaaaaaaaa")])
    assert _run(tmp_path, "GO-SCA-001") == []


def test_sca001_pseudo_version_and_incompatible(tmp_path):
    _mod(tmp_path, requires=[("example.org/pseudo", "v0.0.0-20220314234659-1baeb1ce4c0b"), ("example.org/lib", "v2.0.0+incompatible")])
    fs = {f.title: f for f in _run(tmp_path, "GO-SCA-001")}
    assert set(fs) == {"Known vulnerable module example.org/pseudo", "Known vulnerable module example.org/lib"}
    assert all(f.confidence is None for f in fs.values())


def test_sca001_no_fixed_version(tmp_path):
    _mod(tmp_path, requires=[("example.org/nofix", "v0.3.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.severity == "high" and "no fixed version" in f.description.lower()


def test_sca001_indirect_counts(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0 // indirect")])
    _w(tmp_path, "go.mod", (tmp_path / "go.mod").read_text().replace("v1.3.0 // indirect", "v1.3.0 // indirect"))
    assert len(_run(tmp_path, "GO-SCA-001")) == 1


def test_sca001_unmaintained_module_uses_its_severity_and_successor(tmp_path):
    _mod(tmp_path, requires=[("example.org/dead", "v1.0.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.severity == "high" and f.confidence is None and "example.org/live" in f.description


def test_sca001_unmaintained_without_successor_defaults_to_medium(tmp_path):
    _mod(tmp_path, requires=[("example.org/dead2", "v1.0.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.severity == "medium" and "No successor is named" in f.description


def test_sca001_indirect_unmaintained_is_a_note_not_a_finding(tmp_path):
    _w(tmp_path, "go.mod", "module a\ngo 1.25\nrequire example.org/dead v1.0.0 // indirect\n")
    m = _model(tmp_path)
    assert [f for f in rules_sca.check_project(m) if f.check_id == "GO-SCA-001"] == []
    assert any("example.org/dead" in n and "indirectly" in n for n in rules_sca.notes(m))


def test_sca001_no_fixed_range_matches_every_version_form(tmp_path):
    for v in ("v0.0.0", "v0.0.0-20200101000000-abcdef123456", "v2.3.0+incompatible", "v1.0.0-rc.1", "v9.9.9"):
        assert rules_sca.version_in(">=0.0.0-0", v) is True, v


def test_sca001_prerelease_bounds():
    assert rules_sca.version_in("<5.0.0-rc.1", "v5.0.0-beta.2") is True
    assert rules_sca.version_in("<5.0.0-rc.1", "v5.0.0-rc.1") is False
    assert rules_sca.version_in(">=4.0.0-preview1 <4.0.0", "v4.0.0-preview2") is True
    assert rules_sca.version_in(">=4.0.0-preview1 <4.0.0", "v3.9.0") is False


def test_sca001_unrated_advisory_says_so(tmp_path):
    _mod(tmp_path, requires=[("example.org/unrated", "v0.9.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.severity == "medium" and "no severity" in f.description and "GHSA-aaaa-bbbb-cccc" in f.description


def test_sca001_old_go_directive_is_review_with_reason(tmp_path):
    _mod(tmp_path, go="1.16", requires=[("example.org/lib", "v1.3.0")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "1.17" in f.description


def test_sca001_missing_go_directive_is_review(tmp_path):
    _w(tmp_path, "go.mod", "module a\nrequire example.org/lib v1.3.0\n")
    assert _run(tmp_path, "GO-SCA-001")[0].confidence == "REVIEW"


def test_sca001_workspace_member_is_review(tmp_path):
    _w(tmp_path, "go.work", "go 1.25\nuse ./a\n")
    _w(tmp_path, "a/go.mod", "module a\ngo 1.25\nrequire example.org/lib v1.3.0\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "workspace" in f.description


def test_sca001_vendored_version_wins_and_is_definite(tmp_path):
    _mod(tmp_path, go="1.16", requires=[("example.org/lib", "v1.5.0")])
    _w(tmp_path, "vendor/modules.txt", "# example.org/lib v1.3.0\n## explicit\nexample.org/lib\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence is None and "v1.3.0" in f.description and "vendor/modules.txt" in f.description


def test_sca001_vendored_version_fixed_while_require_is_old(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")])
    _w(tmp_path, "vendor/modules.txt", "# example.org/lib v1.6.0\n## explicit\nexample.org/lib\n")
    assert _run(tmp_path, "GO-SCA-001") == []


def test_sca001_vendored_but_replaced_by_a_local_path_is_not_definite(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")], extra="replace example.org/lib => ./third_party/lib\n")
    _w(tmp_path, "vendor/modules.txt", "# example.org/lib v1.3.0 => ./third_party/lib\n## explicit\nexample.org/lib\n")
    fs = _run(tmp_path, "GO-SCA-001")
    assert len(fs) == 1 and fs[0].confidence == "REVIEW" and "local path" in fs[0].description


def test_sca001_replace_by_local_path_is_review(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")], extra="replace example.org/lib => ../lib\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "../lib" in f.description


def test_sca001_replace_by_a_fixed_version_of_the_same_module_is_clean(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")], extra="replace example.org/lib v1.3.0 => example.org/lib v1.6.0\n")
    assert _run(tmp_path, "GO-SCA-001") == []


def test_sca001_replace_by_an_old_version_of_the_same_module_is_checked_at_that_version(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.9.0")], extra="replace example.org/lib => example.org/lib v1.3.0\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence is None and "v1.3.0" in f.description and f.line == 8


def test_sca001_replace_by_another_module_checks_the_new_path_at_its_own_version(tmp_path):
    _mod(tmp_path, requires=[("example.org/other", "v1.0.0")], extra="replace example.org/other => example.org/fork v1.5.0\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert "example.org/fork" in f.title and "v1.5.0" in f.description and f.confidence is None


def test_sca001_replace_by_another_module_keeps_the_old_one_as_review(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")], extra="replace example.org/lib => github.com/me/lib v1.3.1\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "another module" in f.description and "github.com/me/lib" in f.description


def test_sca001_replace_from_go_work_points_at_go_work(tmp_path):
    _w(tmp_path, "go.work", "go 1.25\nuse ./a\nreplace example.org/other => example.org/fork v1.5.0\n")
    _w(tmp_path, "a/go.mod", "module a\ngo 1.25\nrequire example.org/other v1.0.0\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.file == "go.work" and f.line == 3 and f.confidence == "REVIEW"


def test_sca001_version_only_in_go_sum_with_zip_hash_is_review(tmp_path):
    _mod(tmp_path, requires=[], sum_="example.org/lib v1.3.0 h1:abc=\nexample.org/lib v1.3.0/go.mod h1:def=\n")
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "go.sum" in f.description
    _mod(tmp_path, requires=[], sum_="example.org/lib v1.3.0/go.mod h1:def=\n")
    assert _run(tmp_path, "GO-SCA-001") == []


def test_sca001_unparsable_version_is_review(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "master")])
    f = _run(tmp_path, "GO-SCA-001")[0]
    assert f.confidence == "REVIEW" and "cannot be compared" in f.description


def test_sca001_one_finding_per_module_and_gomod(tmp_path):
    _w(tmp_path, "a/go.mod", "module a\ngo 1.25\nrequire example.org/lib v1.3.0\n")
    _w(tmp_path, "b/go.mod", "module b\ngo 1.21\nrequire example.org/lib v1.3.0\n")
    assert sorted(f.file for f in _run(tmp_path, "GO-SCA-001")) == ["a/go.mod", "b/go.mod"]


def test_sca001_skipped_directories_give_nothing(tmp_path):
    for d in ("testdata/x", "vendor/x", "node_modules/x"):
        _w(tmp_path, f"{d}/go.mod", "module a\ngo 1.25\nrequire example.org/lib v1.3.0\n")
    assert _run(tmp_path) == []


def test_findings_are_the_same_in_a_degraded_run(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")])
    a = [(f.check_id, f.file, f.line, f.confidence) for f in _run(tmp_path)]
    b = [(f.check_id, f.file, f.line, f.confidence) for f in _run(tmp_path, degraded="helper failed")]
    assert a == b and a and a[0][3] is None


# -- GO-SCA-002 --------------------------------------------------------------------------------------------------------
def _docker(tmp_path, text, name="Dockerfile"):
    _mod(tmp_path, requires=[])
    _w(tmp_path, name, text)
    return _run(tmp_path, "GO-SCA-002")


def test_sca002_directive_past_end_is_review_low(tmp_path):
    _mod(tmp_path, go="1.20", requires=[])
    f = _run(tmp_path, "GO-SCA-002")[0]
    assert f.severity == "low" and f.confidence == "REVIEW" and f.line == 3 and "minimum" in f.description


def test_sca002_supported_and_newer_than_the_table_give_nothing(tmp_path):
    for go in ("1.25", "1.25.3", "1.30", "1.99.1"):
        _mod(tmp_path, go=go, requires=[])
        assert _run(tmp_path, "GO-SCA-002") == [], go


def test_sca002_a_newer_toolchain_decides(tmp_path):
    _mod(tmp_path, go="1.20", requires=[], extra="toolchain go1.25.1\n")
    assert _run(tmp_path, "GO-SCA-002") == []
    _mod(tmp_path, go="1.20", requires=[], extra="toolchain go1.21.5\n")
    f = _run(tmp_path, "GO-SCA-002")[0]
    assert "toolchain" in f.description and "1.21" in f.title


def test_sca002_a_release_between_rows_uses_the_newer_row(tmp_path):
    _mod(tmp_path, go="1.18", requires=[])
    assert len(_run(tmp_path, "GO-SCA-002")) == 1


@pytest.mark.parametrize("line", [
    "FROM golang:1.20", "FROM golang:1.20-alpine", "FROM golang:1.20.3-bookworm", "FROM --platform=$BUILDPLATFORM golang:1.20 AS build",
    "FROM docker.io/library/golang:1.20", "FROM mirror.example.com/library/golang:1.20",
    "FROM golang:1.20@sha256:" + "a" * 64, "FROM golang:1.20.1-alpine3.18@sha256:" + "b" * 64, "from golang:1.21rc1",
    "FROM mirror.example.com:5000/golang:1.20 AS b",
])
def test_sca002_dockerfile_from_forms(tmp_path, line):
    fs = _docker(tmp_path, f"# comment\n{line}\nRUN go build\n")
    assert len(fs) == 1 and fs[0].severity == "medium" and fs[0].confidence is None
    assert fs[0].file == "Dockerfile" and fs[0].line == 2


@pytest.mark.parametrize("line", [
    "FROM golang:1.25", "FROM golang:1.25-alpine", "FROM golang:1-alpine", "FROM golang:latest", "FROM golang:alpine", "FROM golang",
    "FROM golang:1.99", "FROM myorg/golang:1.20", "FROM alpine:3.19", "FROM golang:$VER", "FROM golang:${VER}-alpine",
    "FROM golang@sha256:" + "c" * 64,
])
def test_sca002_dockerfile_gives_nothing(tmp_path, line):
    assert _docker(tmp_path, line + "\n") == []


def test_sca002_arg_default_used_in_from(tmp_path):
    fs = _docker(tmp_path, "ARG GO_VERSION=1.20\nFROM golang:${GO_VERSION}-alpine AS b\nFROM alpine\n")
    assert len(fs) == 1 and fs[0].line == 2
    assert len(_docker(tmp_path, 'ARG GO_VERSION="1.21"\nFROM golang:$GO_VERSION\n')) == 1
    assert _docker(tmp_path, "ARG GO_VERSION\nFROM golang:${GO_VERSION}\n") == []
    assert _docker(tmp_path, "FROM alpine\nARG GO_VERSION=1.20\nFROM golang:${GO_VERSION}\n") == []     # not global: unresolved


def test_sca002_every_stage_and_continuation(tmp_path):
    fs = _docker(tmp_path, "FROM golang:1.20 AS a\nFROM \\\n  golang:1.21 AS b\n")
    assert [f.line for f in fs] == [1, 2]


@pytest.mark.parametrize("name", ["Dockerfile.prod", "api.dockerfile", "Containerfile", "deploy/svc/Dockerfile", "Dockerfile.dev"])
def test_sca002_dockerfile_names(tmp_path, name):
    assert len(_docker(tmp_path, "FROM golang:1.20\n", name=name)) == 1


@pytest.mark.parametrize("name", ["vendor/x/Dockerfile", "node_modules/x/Dockerfile", "testdata/Dockerfile", ".git/Dockerfile",
                                  "Dockerfile.dockerignore", "docker.md"])
def test_sca002_dockerfile_never_read(tmp_path, name):
    assert _docker(tmp_path, "FROM golang:1.20\n", name=name) == []


def test_sca002_dockerfile_without_a_go_module_gives_nothing(tmp_path):
    _w(tmp_path, "Dockerfile", "FROM golang:1.20\n")
    assert _run(tmp_path, "GO-SCA-002") == []


def test_sca002_big_dockerfile_gives_a_note_and_no_exception(tmp_path):
    _mod(tmp_path, requires=[])
    _w(tmp_path, "Dockerfile", "FROM golang:1.20\n" + "# x\n" * 300_000)
    m = _model(tmp_path)
    assert rules_sca.check_project(m) == [f for f in rules_sca.check_project(m) if f.check_id != "GO-SCA-002"]
    assert any("Dockerfile" in n and "1 MB" in n for n in rules_sca.notes(m))


def test_sca002_hostile_dockerfile_is_fast(tmp_path):
    import time
    _mod(tmp_path, requires=[])
    _w(tmp_path, "Dockerfile", "FROM " + "golang:" + "1." * 40_000 + "\nARG " + "A=" * 50_000 + "\n" + "\\\n" * 50_000)
    t = time.time()
    rules_sca.check_project(_model(tmp_path))
    assert time.time() - t < 5


# -- notes and failures ------------------------------------------------------------------------------------------------
def test_note_once_with_the_table_date_and_the_option(tmp_path):
    _mod(tmp_path, requires=[])
    ns = rules_sca.notes(_model(tmp_path))
    dated = [n for n in ns if "2026-12-01" in n]
    assert len(dated) == 1 and "--sca" in dated[0]


def test_no_modules_no_note_no_finding(tmp_path):
    _w(tmp_path, "main.go", "package main\n")
    m = _model(tmp_path)
    assert rules_sca.check_project(m) == [] and rules_sca.notes(m) == []


def test_parser_notes_come_through(tmp_path):
    _w(tmp_path, "go.mod", "module a\ngo 1.25\nrequire (\n\tjunk\n)\n")
    assert any("go.mod:4" in n for n in rules_sca.notes(_model(tmp_path)))


def test_broken_table_gives_a_note_and_no_exception(tmp_path, monkeypatch):
    _mod(tmp_path, go="1.20", requires=[("example.org/lib", "v1.3.0")])
    bad = tmp_path / "bad.json"
    for text in ("{not json", "[]", "null", '{"modules": 5}'):
        bad.write_text(text, encoding="utf-8")
        monkeypatch.setattr(rules_sca, "TABLE_PATH", bad)
        m = _model(tmp_path)
        rules_sca.check_project(m)
        assert rules_sca.notes(m), text
    monkeypatch.setattr(rules_sca, "TABLE_PATH", tmp_path / "missing.json")
    m = _model(tmp_path)
    assert rules_sca.check_project(m) == [] or all(f.check_id != "GO-SCA-001" for f in rules_sca.check_project(m))
    assert any("table" in n for n in rules_sca.notes(m))


def test_bad_rows_are_skipped_with_a_note(tmp_path, monkeypatch):
    t = dict(TABLE)
    t["modules"] = TABLE["modules"] + [{"module": "x/y", "advisory": "A", "url": "https://pkg.go.dev/vuln/A", "affected": "garbage",
                                        "fixed": "", "severity": "low"}]
    p = tmp_path / "t2.json"
    p.write_text(json.dumps(t), encoding="utf-8")
    monkeypatch.setattr(rules_sca, "TABLE_PATH", p)
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")])
    m = _model(tmp_path)
    assert len(rules_sca.check_project(m)) >= 1
    assert any("could not be read and were skipped" in n for n in rules_sca.notes(m))


def test_an_exception_inside_a_rule_never_escapes(tmp_path, monkeypatch):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")])
    monkeypatch.setattr(rules_sca, "_sca001_findings", lambda out: 1 / 0)
    monkeypatch.setattr(buildfiles, "check", lambda root: 1 / 0)
    m = _model(tmp_path)
    assert isinstance(rules_sca.check_project(m), list)
    ns = rules_sca.notes(m)
    assert any("GO-SCA-001 failed" in n for n in ns) and any("GO-SCA-005 failed" in n for n in ns)


def test_go_sca_005_comes_through_this_module(tmp_path):
    _mod(tmp_path, requires=[])
    _w(tmp_path, "Makefile", "export GOSUMDB=off\n")
    assert [f.check_id for f in _run(tmp_path)] == ["GO-SCA-005"]


def test_note_is_partial_and_counts_come_from_the_table(tmp_path):
    _w(tmp_path, "a/go.mod", "module a\ngo 1.25\nrequire (\n\texample.org/lib v1.9.0\n\texample.org/x v1.0.0\n)\n")
    _w(tmp_path, "b/go.mod", "module b\ngo 1.25\nrequire (\n\texample.org/lib v1.9.0\n\texample.org/y v1.0.0 // indirect\n)\n")
    n = rules_sca.notes(_model(tmp_path))[0]
    n_adv = len(TABLE["modules"])
    n_mod = len({r["module"] for r in TABLE["modules"]})
    assert f"{n_adv} advisories for {n_mod} modules" in n and "2026-12-01" in n
    assert "2 of 3 required modules have no row" in n          # lib is known; x and y are not; lib counted once
    assert f"{len(TABLE['unmaintained'])} abandoned modules" in n
    assert "not proven safe" in n and "--sca" in n and "govulncheck" in n


def test_note_appears_without_findings_and_when_degraded(tmp_path):
    _mod(tmp_path, requires=[("example.org/lib", "v1.9.0")], sum_="example.org/lib v1.9.0 h1:a=\nexample.org/lib v1.9.0/go.mod h1:b=\n")
    for deg in (None, "helper failed"):
        m = _model(tmp_path, degraded=deg)
        assert rules_sca.check_project(m) == []
        assert any("is partial" in n for n in rules_sca.notes(m))


def test_note_when_the_table_does_not_load_says_nothing_was_checked(tmp_path, monkeypatch):
    _mod(tmp_path, requires=[("example.org/lib", "v1.3.0")])
    monkeypatch.setattr(rules_sca, "TABLE_PATH", tmp_path / "nope.json")
    ns = rules_sca.notes(_model(tmp_path))
    assert any("no module was checked" in n for n in ns)
    assert not any("is partial" in n for n in ns)


def test_rules_sca_is_registered_with_the_config_analyzer():
    from languages.go.analyzers import PROJECT_CHECKS
    assert rules_sca.check_project in PROJECT_CHECKS


# -- GO-SCA-003 --------------------------------------------------------------------------------------------------------
SUMS = "example.org/a v1.0.0 h1:x=\nexample.org/a v1.0.0/go.mod h1:y=\n"


def test_sca003_missing_go_sum_is_medium_definite(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")])
    f = _run(tmp_path, "GO-SCA-003")
    assert len(f) == 1 and f[0].severity == "medium" and f[0].confidence is None and f[0].line == 6


def test_sca003_no_requirement_no_finding(tmp_path):
    _mod(tmp_path, requires=[])
    assert _run(tmp_path, "GO-SCA-003") == []


def test_sca003_only_locally_replaced_requirements_no_finding(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], extra="replace example.org/a => ./a\n")
    assert _run(tmp_path, "GO-SCA-003") == []


def test_sca003_replaced_by_a_module_still_needs_go_sum(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], extra="replace example.org/a => example.org/b v1.1.0\n")
    assert len(_run(tmp_path, "GO-SCA-003")) == 1


def test_sca003_is_review_with_vendor_or_workspace(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")])
    _w(tmp_path, "vendor/modules.txt", "# example.org/a v1.0.0\n")
    assert _run(tmp_path, "GO-SCA-003")[0].confidence == "REVIEW"
    ws = tmp_path / "ws"
    _w(ws, "go.work", "go 1.25\nuse ./a\n")
    _w(ws, "a/go.mod", "module a\ngo 1.25\nrequire example.org/a v1.0.0\n")
    assert _run(ws, "GO-SCA-003")[0].confidence == "REVIEW"


def test_sca003_go_work_sum_does_not_make_go_sum_exist(tmp_path):
    _w(tmp_path, "go.work", "go 1.25\nuse ./a\n")
    _w(tmp_path, "go.work.sum", SUMS)
    _w(tmp_path, "a/go.mod", "module a\ngo 1.25\nrequire example.org/a v1.0.0\n")
    f = _run(tmp_path, "GO-SCA-003")
    assert len(f) == 1 and f[0].title == "go.sum is missing" and f[0].confidence == "REVIEW"


def test_sca003_complete_go_sum_gives_nothing(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], sum_=SUMS)
    assert _run(tmp_path, "GO-SCA-003") == []
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], sum_="example.org/a v1.0.0/go.mod h1:y=\n")   # a /go.mod line is a line
    assert _run(tmp_path, "GO-SCA-003") == []


def test_sca003_requirement_missing_from_go_sum_is_one_low_review_naming_five(tmp_path):
    reqs = [(f"example.org/m{i}", "v1.0.0") for i in range(8)]
    _mod(tmp_path, requires=reqs + [("example.org/a", "v1.0.0")], sum_=SUMS)
    f = _run(tmp_path, "GO-SCA-003")
    assert len(f) == 1 and f[0].severity == "low" and f[0].confidence == "REVIEW"
    d = f[0].description
    assert "8 of 9" in d and "and 3 more" in d and d.count("example.org/m") == 5 and f[0].line == 6


def test_sca003_other_version_in_go_sum_is_missing(tmp_path):
    _mod(tmp_path, requires=[("example.org/a", "v1.1.0")], sum_=SUMS)
    assert len(_run(tmp_path, "GO-SCA-003")) == 1


def test_sca003_replacement_version_is_the_one_looked_up(tmp_path):
    sums = "example.org/b v1.1.0 h1:x=\n"
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], extra="replace example.org/a => example.org/b v1.1.0\n", sum_=sums)
    assert _run(tmp_path, "GO-SCA-003") == []
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], extra="replace example.org/a => example.org/b v1.2.0\n", sum_=sums)
    assert "example.org/b v1.2.0" in _run(tmp_path, "GO-SCA-003")[0].description


def test_sca003_unreadable_go_sum_is_not_reported_as_missing(tmp_path, monkeypatch):
    _mod(tmp_path, requires=[("example.org/a", "v1.0.0")], sum_=SUMS)
    real = Path.read_bytes

    def fake(self):
        if self.name == "go.sum":
            raise PermissionError("no")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", fake)
    m = _model(tmp_path)
    assert rules_sca.check_project(m) == []
    assert any("go.sum" in n for n in rules_sca.notes(m))


# -- GO-SCA-004 --------------------------------------------------------------------------------------------------------
def _rep(tmp_path, line, **kw):
    _mod(tmp_path, requires=[], extra=line + "\n", **kw)
    return _run(tmp_path, "GO-SCA-004")


@pytest.mark.parametrize("line", ["replace example.org/a => ../shared", "replace example.org/a => ../../x/y", "replace example.org/a => ./../out",
                                  "replace example.org/a v1.0.0 => ..\\out"])
def test_sca004_path_outside_the_root_is_low_review(tmp_path, line):
    f = _rep(tmp_path, line)
    assert len(f) == 1 and f[0].severity == "low" and f[0].confidence == "REVIEW" and f[0].line == 7
    assert "outside the scan root" in f[0].description


@pytest.mark.parametrize("line", ["replace example.org/a => /opt/a", "replace example.org/a => C:/src/a", "replace example.org/a => C:\\src\\a"])
def test_sca004_absolute_path_is_low_review(tmp_path, line):
    f = _rep(tmp_path, line)
    assert len(f) == 1 and f[0].severity == "low" and "absolute" in f[0].description and "a" in f[0].description


@pytest.mark.parametrize("line", ["replace example.org/a => ./a", "replace example.org/a => ./sub/../a", "replace example.org/a => example.org/a v1.2.0",
                                  "replace example.org/a v1.0.0 => example.org/a v1.0.1", "replace example.org/a => ."])
def test_sca004_inside_the_root_or_same_module_gives_nothing(tmp_path, line):
    assert _rep(tmp_path, line) == []


def test_sca004_path_is_judged_from_the_folder_of_its_go_mod(tmp_path):
    _w(tmp_path, "svc/go.mod", "module s\ngo 1.25\nreplace example.org/a => ../lib\n")
    assert _run(tmp_path, "GO-SCA-004") == []                       # svc/../lib is inside the root
    _w(tmp_path, "svc/go.mod", "module s\ngo 1.25\nreplace example.org/a => ../../lib\n")
    assert len(_run(tmp_path, "GO-SCA-004")) == 1


def test_sca004_go_work_replace_points_at_go_work_once(tmp_path):
    _w(tmp_path, "go.work", "go 1.25\nuse ./a\nuse ./b\nreplace example.org/a => ../out\n")
    for d in ("a", "b"):
        _w(tmp_path, f"{d}/go.mod", f"module {d}\ngo 1.25\n")
    f = _run(tmp_path, "GO-SCA-004")
    assert len(f) == 1 and f[0].file == "go.work" and f[0].line == 4


def test_sca004_other_module_severity(tmp_path):
    f = _rep(tmp_path, "replace example.com/plain => github.com/me/plain v1.0.0")
    assert f[0].severity == "low" and f[0].confidence == "REVIEW" and "github.com/me/plain v1.0.0" in f[0].description
    for old in ("golang.org/x/net", "google.golang.org/grpc", "github.com/gin-gonic/gin", "example.org/lib", "example.org/dead"):
        assert _rep(tmp_path, f"replace {old} => github.com/me/f v1.0.0")[0].severity == "medium", old


@pytest.mark.parametrize("where,files", [
    ("vendor/modules.txt", {"vendor/modules.txt": "# example.org/dead v1.0.0\nexample.org/dead\n"}),
    ("go.sum", {"go.sum": "example.org/dead v1.0.0 h1:abc=\n"}),
])
def test_sca001_abandoned_module_known_only_from_vendor_or_sum_is_named_in_the_note(tmp_path, where, files):
    # go.mod before 1.17 does not list indirect modules: the module is built but has no require line
    _w(tmp_path, "go.mod", "module a\ngo 1.16\nrequire example.org/other v1.0.0\n")
    for rel, body in files.items():
        _w(tmp_path, rel, body)
    m = _model(tmp_path)
    assert [f for f in rules_sca.check_project(m) if f.check_id == "GO-SCA-001"] == []
    assert any("example.org/dead" in n and "indirectly" in n for n in rules_sca.notes(m))


def test_sca001_abandoned_module_in_sum_only_and_replaced_by_a_path_is_not_named(tmp_path):
    _w(tmp_path, "go.mod", "module a\ngo 1.16\nrequire example.org/other v1.0.0\nreplace example.org/dead => ./dead\n")
    _w(tmp_path, "go.sum", "example.org/dead v1.0.0 h1:abc=\n")
    assert not any("example.org/dead" in n and "indirectly" in n for n in rules_sca.notes(_model(tmp_path)))
