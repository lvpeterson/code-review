"""Shared helpers for the Go config rules: which facts a rule reads, and how sure a finding is.

A finding is definite (``confidence=None``) only when the fact was resolved by the type checker, or the deciding
value is a literal written at that spot in a run that is not degraded. Everything else is ``"REVIEW"``: a value the
scanner could not prove is never reported as safe, and never as certain.
"""
from __future__ import annotations

import re

from core.models import Finding
from languages.go.facts import CallFact, CompositeFact, Value
from languages.go.model import GoModel
from languages.go.tables import load_tables

REVIEW = "REVIEW"

# A literal as written in Go source: an interpreted or raw string, a rune, a number, or true/false.
_LITERAL = re.compile(
    r"""^(?:
        "(?:[^"\\\n]|\\.)*"
      | `[^`]*`
      | '(?:[^'\\\n]|\\.)+'
      | [+-]?(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO]?[0-7_]+|\d[\d_]*(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)
      | true | false
    )$""", re.VERBOSE)


def _is_literal(v: Value) -> bool:
    """True when ``v`` is a constant whose source text is the literal itself, not a name for it."""
    return v.kind == "const" and v.const is not None and bool(_LITERAL.match(v.text.strip()))


def confidence(fact, *values: Value, degraded: bool) -> str | None:
    """None (definite) or ``"REVIEW"`` for a finding decided by ``values`` of ``fact``.

    None only when (a) ``fact.resolution == "type"`` and every deciding value has a non-null ``const``, or (b) the run
    is not degraded (``degraded`` is false) and every deciding value is a literal written at that spot (``kind ==
    "const"`` and the text is the literal, not a name such as ``skip`` or ``tls.VersionTLS10``). Otherwise REVIEW.
    With no values there is nothing proving the decision, so the answer is REVIEW.

    ``degraded`` is required and keyword-only: pass ``bool(model.degraded)``. It is not defaulted so that a rule
    cannot forget it and report a finding from a degraded run as definite.
    """
    if not values:
        return REVIEW
    if fact.resolution == "type" and all(v.const is not None for v in values):
        return None
    if not degraded and all(_is_literal(v) for v in values):
        return None
    return REVIEW


def finding(rule_id: str, severity: str, title: str, description: str, fact, confidence: str | None) -> Finding:
    """A project-wide finding at the fact's file and line (no route)."""
    return Finding(check_id=rule_id, severity=severity, title=title, description=description,
                   file=fact.file, line=fact.line, route=None, confidence=confidence)


def calls_for(model: GoModel, rule_id: str) -> list[CallFact]:
    """The call facts whose ``watch.calls`` row lists ``rule_id``."""
    tables = load_tables()
    out = []
    for c in model.facts.calls:
        row = tables.watch_call(c.pkg, c.recv, c.name)
        if row and rule_id in row["rules"]:
            out.append(c)
    return out


def composites_for(model: GoModel, rule_id: str) -> list[CompositeFact]:
    """The composite facts whose ``watch.types`` row lists ``rule_id``."""
    tables = load_tables()
    out = []
    for c in model.facts.composites:
        row = tables.watch_type(c.pkg, c.type_name)
        if row and rule_id in row["rules"]:
            out.append(c)
    return out


VarKey = tuple[str | None, str | None, int | None, str]


def _var_key(c: CompositeFact) -> VarKey:
    return (c.file, c.function, c.closure_line, c.var)


def facts_by_var(composites: list[CompositeFact]) -> dict[VarKey, dict[str, list[tuple[Value, CompositeFact]]]]:
    """Every setting of every field of one value, in the order it is made, keyed by ``(file, function,
    closure_line, var)``.

    The literal comes first, then ``origin == "assign"`` facts in line order. Two closures of one function never
    share a key, so a safe assignment in one cannot hide an unsafe literal in the other. A fact with no variable
    is not grouped. A rule judges each setting itself and uses the last one to know which is in force.
    """
    out: dict[VarKey, dict[str, list[tuple[Value, CompositeFact]]]] = {}
    ordered = sorted((c for c in composites if c.var), key=lambda c: (c.origin != "literal", c.line))
    for c in ordered:
        fields = out.setdefault(_var_key(c), {})
        for name, value in c.fields.items():
            fields.setdefault(name, []).append((value, c))
    return out


def objects_by_var(composites: list[CompositeFact]) -> dict[VarKey, dict[str, Value]]:
    """The fields of one value, merged by ``(file, function, closure_line, var)``: the last setting of a field wins
    (``cfg := &tls.Config{}; cfg.InsecureSkipVerify = true``). A fact with no variable is not merged."""
    return {k: {f: sets[-1][0] for f, sets in fields.items()} for k, fields in facts_by_var(composites).items()}


def map_composites(model: GoModel) -> list[CompositeFact]:
    """The composite facts of ``map[string]...`` literals (the producers emit only those with a secret-named key).
    They carry no ``watch.types`` row, so ``composites_for`` never returns them."""
    return [c for c in model.facts.composites if c.type_name == "map"]


_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


def redact(value: object) -> str:
    """A secret for a description: its first 2 characters and its length, never the value. A value of 2 characters
    or fewer shows no characters at all."""
    s = str(value)
    head = f"starts with `{s[:2]}`, " if len(s) > 2 else ""
    return f"{head}{len(s)} characters"


def shown(v: Value) -> str:
    """How to name an expression in a description without printing a secret: its text when that is only a name (an
    identifier or a selector), else a generic phrase (the text of a literal would be the secret)."""
    t = v.text.strip()
    if _IDENT.match(t) and v.kind != "nil":
        return f"`{t}`"
    return "a literal expression" if v.const is not None else "an expression"
