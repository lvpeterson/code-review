"""Review fixes for GO-SCA-001..005 (tasks 1-4): each test failed before the fix."""
from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import date
from pathlib import Path

import pytest

from languages.go import buildfiles, gomod, rules_sca
from languages.go.facts import load_facts
from languages.go.model import GoModel

FACTS = Path(__file__).parent / "fixtures" / "go" / "facts" / "watch_inventory.json"
TABLE = {
    "as_of": "2026-12-01",
    "modules": [
        {"module": "example.org/lib", "advisory": "GO-A-1", "cve": "CVE-1", "url": "https://pkg.go.dev/vuln/GO-A-1",
         "affected": ">=1.0.0 <1.4.2", "fixed": "1.4.2", "severity": "high", "summary": "first flaw"},
    ],
    "unmaintained": [],
    "go_releases": [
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
    p.write_bytes(text if isinstance(text, bytes) else text.encode())


def _model(root):
    return GoModel(root=Path(root), facts=load_facts(json.loads(FACTS.read_text(encoding="utf-8"))), degraded=None)


def _sca(root, rule):
    m = _model(root)
    return [f for f in rules_sca.check_project(m) if f.check_id == rule], rules_sca.notes(m)


def _b5(tmp_path, files):
    _w(tmp_path, "go.mod", "module example.test/app\n\ngo 1.25\n")
    for rel, body in files.items():
        _w(tmp_path, rel, body)
    return buildfiles.check(tmp_path)


# -- GO-SCA-005 --------------------------------------------------------------------------------------------------------
def test_empty_quoted_word_does_not_switch_the_rule_off(tmp_path):
    f, notes = _b5(tmp_path, {"run.sh": 'echo ""\necho \'\'\ngo get -insecure example.test/x\n', ".env": "GOSUMDB=off\n"})
    assert sorted((x.file, x.line) for x in f) == [(".env", 1), ("run.sh", 3)] and notes == []
    f, notes = _sca(tmp_path, "GO-SCA-005")
    assert len(f) == 2 and not any("failed" in n for n in notes)


def test_many_continuation_lines_are_fast(tmp_path):
    t = time.time()
    f, _ = _b5(tmp_path, {"a.sh": "go get -insecure \\\n" * 40_000 + "\n", "Makefile": "GOFLAGS=-insecure \\\n" * 60_000 + "x\n"})
    assert len(f) > 0 and time.time() - t < 5


@pytest.mark.parametrize("name", ["GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK", "GOINSECURE"])
@pytest.mark.parametrize("val", ["golang.org/x/*", "golang.org/x", "golang.org/x/net,github.com/acme/*", "google.golang.org/*",
                                 "google.golang.org/grpc", "git.corp.example,golang.org/x/*"])
def test_public_only_hosts_are_definite(tmp_path, name, val):
    f, _ = _b5(tmp_path, {"Dockerfile": f"ENV {name}={val}\n"})
    assert [(x.severity, x.confidence, x.line) for x in f] == [("medium", None, 1)]


@pytest.mark.parametrize("val", ["golang.org/dl", "example.org/x/*", "github.com/acme/golang.org/x", "git.corp.example/x"])
def test_other_paths_stay_silent(tmp_path, val):
    f, _ = _b5(tmp_path, {"Dockerfile": f"ENV GOPRIVATE={val}\n"})
    assert f == []


@pytest.mark.parametrize("body,line", [
    ("env: {GOSUMDB: off}\n", 1),
    ("env: { GOSUMDB: 'off' , X: 1 }\n", 1),
    ("a: 1\nenv: {X: 1, GOFLAGS: \"-mod=mod -insecure\"}\n", 2),
    ("env: {GOPRIVATE: \"*\"}\n", 1),
    ("steps:\n  - env: {GONOSUMDB: golang.org/x/*}\n", 2),
])
def test_yaml_flow_map_is_read(tmp_path, body, line):
    f, _ = _b5(tmp_path, {"ci.yml": body})
    assert [(x.severity, x.confidence, x.line) for x in f] == [("medium", None, line)]


@pytest.mark.parametrize("body", ["env: {GOSUMDB: sum.golang.org}\n", "env: {GOFLAGS: -mod=vendor, X: off}\n", "env: {X: {GOSUMDBX: off}}\n",
                                  "env: {GOPRIVATE: github.com/acme/*}\n"])
def test_yaml_flow_map_safe_values_are_silent(tmp_path, body):
    assert _b5(tmp_path, {"ci.yml": body})[0] == []


def test_yaml_flow_map_unsettled_is_review(tmp_path):
    f, _ = _b5(tmp_path, {"ci.yml": "env: {GOPRIVATE: '${{ vars.P }}'}\n"})
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


@pytest.mark.parametrize("rel,body,line", [
    (".env", "GOFLAGS=-mod=mod -insecure\n", 1),
    (".env.ci", "A=1\nexport GOFLAGS=-mod=mod -insecure\n", 2),
    ("go.env", "GOFLAGS=-mod=mod -insecure # why\n", 1),
    ("Makefile", "GOFLAGS=-mod=mod -insecure\n", 1),
    ("rules.mk", "export GOFLAGS=-mod=mod -insecure\n", 1),
    ("ci.yml", "env:\n  - GOFLAGS=-mod=mod -insecure\n", 2),
])
def test_unquoted_multi_word_value_is_read_whole_where_the_file_is_not_a_shell_line(tmp_path, rel, body, line):
    f, _ = _b5(tmp_path, {rel: body})
    assert [(x.severity, x.confidence, x.line) for x in f] == [("medium", None, line)]


@pytest.mark.parametrize("rel,body", [
    ("Makefile", "build:\n\tGOFLAGS=-mod=mod -insecure go build\n"),     # shell: the command is `-insecure`
    ("run.sh", "GOFLAGS=-mod=mod -insecure go build\n"),
    ("Dockerfile", "RUN GOFLAGS=-mod=mod go build -insecure\n"),
    ("ci.yml", "run: GOFLAGS=-mod=mod go test -v -insecure\n"),
    (".env", "GOFLAGS=-mod=mod\n"),
])
def test_shell_lines_keep_the_first_word(tmp_path, rel, body):
    assert _b5(tmp_path, {rel: body})[0] == []


def test_yaml_script_line_with_a_command_is_still_read(tmp_path):
    f, _ = _b5(tmp_path, {"ci.yml": "jobs:\n  b:\n    steps:\n      - run: |\n          GOSUMDB=off go build\n      - env:\n        - GOSUMDB=off go\n"})
    assert [x.line for x in f] == [5, 7]


@pytest.mark.skipif(os.name != "nt", reason="a directory junction is a Windows thing")
def test_build_file_behind_a_junction_is_not_read(tmp_path):
    out, root = tmp_path / "out", tmp_path / "root"
    out.mkdir()
    root.mkdir()
    (out / ".env").write_text("GOSUMDB=off\n")
    (root / "go.mod").write_text("module example.test/app\n\ngo 1.25\n")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(root / "link"), str(out)], capture_output=True)
    if r.returncode != 0:
        pytest.skip("cannot create a junction here")
    f, notes = buildfiles.check(root)
    assert f == [] and any("link/.env" in n and "outside" in n for n in notes)


# -- GO-SCA-001 --------------------------------------------------------------------------------------------------------
def _go(tmp_path, go="1.14", requires="", sum_=None):
    _w(tmp_path, "go.mod", f"module example.com/app\n\ngo {go}\n{requires}")
    if sum_ is not None:
        _w(tmp_path, "go.sum", sum_)


def test_vendored_module_the_go_mod_does_not_list_is_checked(tmp_path):
    _go(tmp_path, sum_="")
    _w(tmp_path, "vendor/modules.txt", "# example.org/other v1.0.0\n## explicit\nexample.org/other\n# example.org/lib v1.3.0\nexample.org/lib\n")
    f, _ = _sca(tmp_path, "GO-SCA-001")
    assert len(f) == 1 and f[0].confidence is None and f[0].file == "vendor/modules.txt" and f[0].line == 4
    assert "v1.3.0" in f[0].description and "vendor/modules.txt" in f[0].description


def test_vendored_unlisted_module_in_a_subfolder_module_and_fixed_version(tmp_path):
    _go(tmp_path, sum_="")
    _w(tmp_path, "svc/go.mod", "module example.com/svc\n\ngo 1.14\n")
    _w(tmp_path, "svc/go.sum", "")
    _w(tmp_path, "svc/vendor/modules.txt", "# example.org/lib v1.3.0\nexample.org/lib\n")
    _w(tmp_path, "vendor/modules.txt", "# example.org/lib v1.9.0\nexample.org/lib\n")
    f, _ = _sca(tmp_path, "GO-SCA-001")
    assert [(x.file, x.line) for x in f] == [("svc/vendor/modules.txt", 1)]


def test_go_sum_only_hit_points_into_go_sum(tmp_path):
    _go(tmp_path, go="1.25", sum_="example.org/zzz v1.0.0 h1:x=\nexample.org/lib v1.3.0 h1:abc=\nexample.org/lib v1.3.0/go.mod h1:def=\n")
    f, _ = _sca(tmp_path, "GO-SCA-001")
    assert [(x.file, x.line, x.confidence) for x in f] == [("go.sum", 2, "REVIEW")]


def test_go_sum_only_hit_in_a_subfolder(tmp_path):
    _w(tmp_path, "svc/go.mod", "module example.com/svc\n\ngo 1.25\n")
    _w(tmp_path, "svc/go.sum", "example.org/lib v1.3.0 h1:abc=\n")
    f, _ = _sca(tmp_path, "GO-SCA-001")
    assert [(x.file, x.line) for x in f] == [("svc/go.sum", 1)]


def test_huge_version_numbers_do_not_hide_the_other_requirements(tmp_path):
    _go(tmp_path, go="1.25", requires="require (\n\texample.org/lib v" + "9" * 5000 + ".0.0\n\texample.org/lib2 v1.0.0\n)\n", sum_="")
    _w(tmp_path, "go.mod", (tmp_path / "go.mod").read_text() + "require example.org/lib v1.3.0\n")
    f, notes = _sca(tmp_path, "GO-SCA-001")
    assert len(f) == 1 and not any("failed" in n for n in notes)
    assert rules_sca.version_in("<1.0.0", "v" + "9" * 5000 + ".0.0") is None
    assert rules_sca.version_in("<1.0.0", "v1.0.0-" + "9" * 5000) is True       # a prerelease is below its release
    assert rules_sca.version_in(">=1.0.0-" + "9" * 5000 + " <1.0.0", "v1.0.0-" + "9" * 5000 + "1") is True
    assert rules_sca.version_in(">=1.0.0-" + "9" * 5000 + " <1.0.0", "v1.0.0-" + "9" * 4999 + "8") is False


def test_a_form_feed_in_go_mod_does_not_move_lines(tmp_path):
    _go(tmp_path, go="1.25", requires="// a\x0cb\n// c\u2028d\nrequire example.org/lib v1.3.0\n", sum_="")
    f, _ = _sca(tmp_path, "GO-SCA-001")
    assert [x.line for x in f] == [6]


def test_go_sum_and_modules_txt_bad_line_numbers_ignore_form_feed(tmp_path):
    _go(tmp_path, go="1.25", sum_="a\x0cb h1:x=\nexample.org/lib v1.3.0 h1:abc=\nbad\n")
    f, notes = _sca(tmp_path, "GO-SCA-001")
    assert [(x.file, x.line) for x in f] == [("go.sum", 2)]
    assert any(n.startswith("go.sum:3:") for n in notes)


def test_dockerfile_line_numbers_ignore_form_feed(tmp_path):
    _go(tmp_path, go="1.25", sum_="")
    _w(tmp_path, "Dockerfile", "# a\x0cb\nFROM golang:1.21\n")
    f, _ = _sca(tmp_path, "GO-SCA-002")
    assert [(x.file, x.line) for x in f if x.file == "Dockerfile"] == [("Dockerfile", 2)]


def test_end_of_support_by_directive_says_why_it_is_review(tmp_path):
    _go(tmp_path, go="1.21", sum_="")
    f, _ = _sca(tmp_path, "GO-SCA-002")
    assert [x.confidence for x in f] == ["REVIEW"]
    assert "minimums" in f[0].description and "newer toolchain may build" in f[0].description


def test_a_replaced_module_the_go_mod_does_not_require_is_review_not_silent(tmp_path):
    """An indirect module of an old go.mod is in no require line; a replace for it must not hide the vendored or summed version."""
    _w(tmp_path, "a/go.mod", "module example.org/a\n\ngo 1.16\n\nreplace example.org/lib => example.org/lib v1.3.0\n")
    _w(tmp_path, "a/vendor/modules.txt", "# example.org/lib v1.1.0 => example.org/lib v1.3.0\n")
    _w(tmp_path, "b/go.mod", "module example.org/b\n\ngo 1.21\n\nreplace example.org/lib v1.0.0 => ../lib\n")
    _w(tmp_path, "b/go.sum", "example.org/lib v1.3.0 h1:x=\nexample.org/lib v1.3.0/go.mod h1:y=\n")
    got = {f.file.split("/")[0]: f for f in rules_sca.check_project(_model(tmp_path)) if f.check_id == "GO-SCA-001"}
    assert set(got) == {"a", "b"}
    assert all(f.confidence == "REVIEW" and "replace" in f.description for f in got.values())


def test_a_broken_checksum_file_gives_a_few_notes_and_a_count(tmp_path):
    _w(tmp_path, "go.mod", "module example.org/a\n\ngo 1.21\n")
    _w(tmp_path, "go.sum", "junk\n" * 5000)
    _mods, notes = gomod.read_modules(tmp_path)
    mine = [n for n in notes if n.startswith("go.sum")]
    assert len(mine) == 6 and "4995 more" in mine[-1], mine


@pytest.mark.parametrize("target", ["./other", "example.org/other v1.0.1", "example.org/fork v1.0.1"])
@pytest.mark.parametrize("vendor", [False, True])
def test_a_replace_does_not_stop_the_go_sum_and_vendor_checks(tmp_path, target, vendor):
    """The crash needed both in one module: a required module with a replace, and a hit that no require line names."""
    _go(tmp_path, requires=f"\nrequire example.org/other v1.0.0\n\nreplace example.org/other => {target}\n",
        sum_="example.org/other v1.0.0 h1:x=\n" + ("" if vendor else "example.org/lib v1.3.0 h1:abc=\n"))
    if vendor:
        _w(tmp_path, "vendor/modules.txt", "# example.org/other v1.0.0\nexample.org/other\n# example.org/lib v1.3.0\nexample.org/lib\n")
    f, notes = _sca(tmp_path, "GO-SCA-001")
    assert [(x.file, x.line) for x in f] == [("vendor/modules.txt", 3) if vendor else ("go.sum", 2)]
    assert not [n for n in notes if "rule failed" in n]
