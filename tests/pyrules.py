"""Test helpers for the Python rule runner: inject rules and read findings by id."""
from __future__ import annotations

from checks.py import rules
from checks.py.rulebase import py_finding


def finding_rule(check_id: str, file: str, *lines: int):
    """A code rule returning one finding per line in `file`."""
    def rule(project):
        return [py_finding(check_id, "low", "t", "d", file, ln) for ln in lines]
    rule.__name__ = f"rule_{check_id.replace('-', '_').lower()}"
    return rule


def crashing_rule(name: str = "crashing_rule"):
    def rule(project, *args):
        raise RuntimeError("boom")
    rule.__name__ = name
    return rule


def inject(monkeypatch, *, code=(), framework=(), lam=()):
    monkeypatch.setattr(rules, "CODE_RULES", tuple(code))
    monkeypatch.setattr(rules, "FRAMEWORK_RULES", tuple(framework))
    monkeypatch.setattr(rules, "LAMBDA_RULES", tuple(lam))


def ids(findings, check_id: str) -> list:
    return [f for f in findings if f.check_id == check_id]
