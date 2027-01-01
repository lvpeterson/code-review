"""Every JAVA- rule id has an OWASP row, is emitted and is named in the Java README, and the ids cover
every Web 2025, Web 2021 and API 2023 category."""
import re
from pathlib import Path

import owasp_inventory as inv
from core import owasp_web
from core.owasp_web import RULES, TITLES

ROOT = Path(__file__).resolve().parent.parent
_ID = re.compile(r"""["'](JAVA-[A-Z]+-\d{3})["']""")
_LISTS = ("2025", "2021", "api2023")


def emitted() -> set[str]:
    paths = [*(ROOT / "checks" / "javaengine").rglob("*.py"), *(ROOT / "languages" / "java").rglob("*.py")]
    return {i for p in paths for i in _ID.findall(p.read_text(encoding="utf-8"))}


def rows() -> set[str]:
    return {r for r in RULES if r.startswith("JAVA-")}


def uncovered(rules) -> list[str]:
    java = [v for r, v in rules.items() if r.startswith("JAVA-")]
    return [f"{key} {code} ({title}) has no JAVA- rule"
            for idx, key in enumerate(_LISTS) for code, title in TITLES[key].items()
            if not any(v[idx] == code for v in java)]


def test_every_row_is_emitted_and_every_emitted_id_has_a_row():
    assert sorted(rows() - emitted()) == []
    assert sorted(emitted() - rows()) == []


def test_every_id_counts_for_java_only():
    assert {i for i in rows() if inv.families_of(i) != {"java"}} == set()


def test_every_id_is_named_in_the_java_readme():
    text = (ROOT / "languages" / "java" / "README.md").read_text(encoding="utf-8")
    assert sorted(i for i in rows() if not re.search(rf"{i}(?!\d)", text)) == []


def test_every_category_has_a_java_rule():
    assert not uncovered(RULES)


def test_coverage_check_names_a_dropped_category(monkeypatch):
    only = {r for r, v in RULES.items() if r.startswith("JAVA-") and v[2] == "API10"}
    assert only
    monkeypatch.setattr(owasp_web, "RULES", {r: v for r, v in RULES.items() if r not in only})
    assert [m.split(" (")[0] for m in uncovered(owasp_web.RULES)] == ["api2023 API10"]
