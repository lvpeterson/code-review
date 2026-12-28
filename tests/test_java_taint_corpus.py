"""Independent taint sample corpus: what the correct answer is for each small app under
tests/fixtures/java/taint_corpus. A family is xfail until its task flips STRICT."""
import json
import re
from pathlib import Path

import pytest

from checks.javaengine import project
from tests.test_java_plan2_e2e import ALL

CORPUS = Path(__file__).parent / "fixtures" / "java" / "taint_corpus"
EXPECTED = json.loads((CORPUS / "expected.json").read_text(encoding="utf-8"))
TAINT_RULES = ("JAVA-INJ-001", "JAVA-INJ-003", "JAVA-PATH-001", "JAVA-SSRF-001")
STRICT = {"sql": False, "cmd": False, "path": False, "ssrf": False, "core": False}


def _param(case):
    family = case.split("/")[0]
    marks = [] if STRICT[family] else [pytest.mark.xfail(strict=STRICT[family], reason="taint family not built yet")]
    return pytest.param(case, id=case, marks=marks)


@pytest.mark.parametrize("case", [_param(c) for c in sorted(EXPECTED)])
def test_corpus_case(case):
    want = EXPECTED[case]
    project.clear_cache()
    every = [f for c in ALL for f in c(CORPUS / case).analyze().findings if f.check_id in TAINT_RULES]
    found = [f for f in every if f.check_id == want["rule"]]
    other = [(f.check_id, f.file, f.line) for f in every if f.check_id != want["rule"]]
    assert other == [], other
    got = [(f.file, f.line, f.confidence, f.severity) for f in found]
    if want["verdict"] == "none":
        assert got == []
        return
    assert len(found) == 1, got
    f = found[0]
    assert (f.file, f.line) == (want["file"], want["line"]), got
    if want["verdict"] == "review":
        assert f.confidence == "REVIEW", got
    else:
        assert f.confidence is None, got
        assert f.severity == want["severity"], got


def test_corpus_is_well_formed():
    dirs = sorted(f"{fam.name}/{case.name}" for fam in CORPUS.iterdir() if fam.is_dir()
                  for case in fam.iterdir() if case.is_dir())
    assert dirs == sorted(EXPECTED)
    assert {c.split("/")[0] for c in dirs} == set(STRICT)
    for family in STRICT:
        verdicts = [v["verdict"] for c, v in EXPECTED.items() if c.startswith(family + "/")]
        assert len(verdicts) >= 12, family
        assert verdicts.count("certain") >= 6, family
        assert verdicts.count("review") >= 2, family
        assert verdicts.count("none") >= 4, family
    for case, want in EXPECTED.items():
        assert (CORPUS / case / "pom.xml").is_file(), case
        assert want["rule"] in TAINT_RULES, case
        assert want["verdict"] in ("certain", "review", "none"), case
        assert (want["severity"] in ("high", "medium")) == (want["verdict"] == "certain"), case
        assert want["why"], case
        if want["verdict"] == "none":
            assert (want["file"], want["line"], want["severity"]) == (None, None, None), case
            continue
        path = CORPUS / case / want["file"]
        assert path.is_file(), case
        lines = path.read_text(encoding="utf-8").splitlines()
        assert 1 <= want["line"] <= len(lines), case
        assert re.search(r"\bnew\b|\w\s*\(", lines[want["line"] - 1]), case
