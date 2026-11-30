"""T-SQL rule set: the Rule list, the post-checks they name, and scan_project.
The injection rules (TSQL-INJ-001..005) know EXEC( ), sp_executesql and the variables
that feed them; the table behind them is in tsql_index.py. The engine is in engine.py
and the profile in tsql_dialect.py.

Patterns match only a short trigger (EXEC(, sp_executesql, a literal ending in FROM ...
joined with +); everything else is a post-check answering from the index with bisect.
"""
from __future__ import annotations

import re
from pathlib import Path

from checks.sqlcode.common import in_string, unit_span
from checks.sqlcode.dialect import classify_project
from checks.sqlcode.engine import (
    POST_CHECKS, FileView, ProjectFacts, Rule, ScanOutcome, SqlHit, scan_files,
)
from checks.sqlcode.tsql_dialect import TSQL
from checks.sqlcode.tsql_index import RUNNERS, Chain, index, parse_chain

UNRESOLVED_NOTE = "The concatenation could not be fully resolved; confirm what reaches this string."
JOB_STEP_NOTE = "This job step is passed by position; confirm which argument is @command."
_JOB_STEPS = frozenset(("sp_add_jobstep", "sp_update_jobstep"))
NUMERIC_NOTE = ("Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; "
                "confirm the declared types.")

_EXEC_TRIGGER = r"\bEXEC(?:UTE)?\s*\("
# every procedure that runs SQL text (RUNNERS in tsql_index.py)
_SP_TRIGGER = (r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
               r"|add_jobstep|update_jobstep)\b")

RULES: list[Rule] = [
    # -- SQL Injection ----------------------------------------------------------------
    Rule("TSQL-INJ-001", "SQL Injection", "HIGH",
         "EXEC( ) with a concatenated, non-literal string",
         "(?i)" + _EXEC_TRIGGER,
         "Build the SQL with sp_executesql and parameters instead of concatenating values "
         + "into EXEC( ); wrap any dynamic identifier in QUOTENAME().",
         match_statement=True,
         post_check="tsql_exec_chain_tainted",
         block_note="A non-literal operand is concatenated into the string run by EXEC( )."),

    Rule("TSQL-INJ-002", "SQL Injection", "HIGH",
         "sp_executesql statement built by concatenation",
         "(?i)" + _SP_TRIGGER,
         "The statement argument of sp_executesql (or another runner) is a concatenation with a non-literal "
         + "operand; pass the values as parameters and wrap identifiers in QUOTENAME(). "
         + "(sp_executesql cannot take an expression, so this only matches code that "
         + "would not compile; TSQL-INJ-003 covers the working two-statement form.)",
         match_statement=True,
         post_check="tsql_spexec_chain_tainted",
         block_note="A non-literal operand is concatenated into the statement text of "
                    + "sp_executesql."),

    Rule("TSQL-INJ-003", "SQL Injection", "HIGH",
         "Dynamic SQL variable built by concatenating a non-literal",
         "(?i)" + _EXEC_TRIGGER + "|" + _SP_TRIGGER,
         "The variable run by EXEC(@v) or sp_executesql is assigned, somewhere in this "
         + "unit, from a + chain with a non-literal operand (the two-statement form of "
         + "TSQL-INJ-001/002). Pass values as sp_executesql parameters and wrap dynamic "
         + "identifiers in QUOTENAME().",
         match_statement=True,
         post_check="tsql_executed_var_tainted",
         block_note="Assignment found in this unit that concatenates a non-literal into "
                    + "this variable."),

    Rule("TSQL-INJ-004", "SQL Injection", "MEDIUM",
         "EXEC or sp_executesql run a variable (verify taint)",
         r"(?i)\bEXEC(?:UTE)?\s*[(@]|" + _SP_TRIGGER,
         "The SQL text is a variable, not a literal; trace every assignment to it and "
         + "confirm no unsanitised input reaches it.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_runs_variable"),

    Rule("TSQL-INJ-005", "SQL Injection", "HIGH",
         "Dynamic identifier built with + and no QUOTENAME",
         # a literal ending in FROM / INTO / UPDATE / JOIN / TABLE (with an optional
         # `[`, `"` or `schema.`) followed by +; the post-check reads what is joined on
         r"(?i)\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+(?:[\[\"]?\w+[\]\"]?\s*\.\s*)?[\[\"]?'\s*\+",
         "Table and column names inserted dynamically must go through QUOTENAME() (or be "
         + "checked against a list) to prevent identifier injection.",
         confidence="REVIEW",
         match_in_strings=True,
         match_statement=True,
         post_check="tsql_unquoted_identifier",
         block_note="No QUOTENAME call found in this unit -- the dynamic identifier "
                    + "appears unvalidated."),
]


# -- Post checks (Rule.post_check) ---------------------------------------------
def _report(view: FileView, chain: Chain) -> bool:
    """Keep a tainted chain. A chain that could not be resolved, or whose type is not
    known, keeps the hit as REVIEW; a numeric chain cannot carry an injection."""
    if not chain.tainted:
        return False
    if chain.shape == "numeric" and chain.conclusive:
        return False
    if chain.numeric_only:
        view.review_note = NUMERIC_NOTE
    elif not chain.conclusive or chain.shape == "ambiguous":
        view.review_note = UNRESOLVED_NOTE
    return True


def _pos(match: re.Match, line_idx: int, view: FileView) -> int:
    return view.offsets[line_idx] + match.start()


def _post_exec_chain_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-001: the EXEC( ) argument is a concatenation with a non-safe operand."""
    span = index(view).exec_parens(_pos(match, line_idx, view))
    if span is None:
        # `EXEC(` that the index did not take as a statement (nested in other text): the
        # argument cannot be read, so keep the hit for review instead of dropping it
        view.review_note = UNRESOLVED_NOTE
        return True
    return _report(view, parse_chain(view, span[0], span[1]))


def _own_call(idx, pos: int, match: re.Match):
    """The call the index has for the runner name `match` (no EXEC) at `pos`, only when that
    call's own name is at exactly that position; a call that starts earlier and runs over
    this name (`EXEC sp_pre` then a bare `sp_executesql` line) is not this runner's call."""
    call = idx.call_at(pos)
    if call is None or call.name != match.group().lower():
        return None
    end = pos + len(match.group())
    return call if end in (call.args_start, call.args_start - 1) else None   # `]` or `"` closes it


def _executed_ranges(match: re.Match, line_idx: int, view: FileView):
    """[(start, end, positional job step)] of the SQL text this trigger runs: the EXEC( )
    argument, or the statement arguments of the runner call; None when the index has no
    such statement."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    if match.group().upper().startswith("EXEC"):
        span = idx.exec_parens(pos)
        return [(span[0], span[1], False)] if span else None
    call = _own_call(idx, pos, match)
    if call is None or call.name not in RUNNERS:
        return None
    job = call.name in _JOB_STEPS
    return [(a.start, a.end, job and a.name is None) for a in idx.executed_args(call)]


def _keep(view: FileView, positional: bool) -> bool:
    """A finding from a job-step argument passed by position is always REVIEW."""
    if positional:
        view.review_note = JOB_STEP_NOTE
    return True


def _post_spexec_chain_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-002: the statement argument of a runner is a tainted chain."""
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        if _report(view, parse_chain(view, start, end)):
            return _keep(view, positional)
    return False


def _post_executed_var_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-003: a variable run here (through parentheses, CAST / CONVERT / ISNULL /
    COALESCE / COLLATE) has a tainted assignment in the unit."""
    idx = index(view)
    lo = hi = None
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        for var in idx.executed_vars(start, end):
            if lo is None:
                lo, hi = unit_span(view, line_idx)   # the whole file (marked) when the unit is a guess
            assignment = idx.tainted_assignment(var, lo, hi)
            if assignment is not None and _report(view, assignment.chain):
                return _keep(view, positional)
    return False


_LITERAL_TAGS = frozenset(("lit_s", "lit_n", "null", "concat"))
_GRANT_WORDS = frozenset(("GRANT", "DENY", "REVOKE"))


def _post_runs_variable(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-004: EXEC @v (not EXEC @rc = proc), or the text run by EXEC( ) or a runner
    is one operand that is not a literal (a variable, a function call, a CASE, a subquery,
    or anything that cannot be parsed). A runner name with no call in the index (for
    example after a CASE with no END) is kept, unless it is in a GRANT, DENY or REVOKE."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    ranges = _executed_ranges(match, line_idx, view)
    if ranges is None:
        if match.group().upper().startswith("EXEC"):
            call = idx.call_at(pos)
            if call is not None:
                return call.name.startswith("@")
            return True            # an EXEC( or EXEC @ the index did not take as a statement
        if _own_call(idx, pos, match) is not None:
            return False           # the index has this runner's call and read its arguments
        return idx.statement_head(pos) not in _GRANT_WORDS
    for start, end, positional in ranges:
        tag = idx.sole_operand(start, end)
        if tag is not None and tag not in _LITERAL_TAGS:
            return _keep(view, positional)
    return False


def _post_unquoted_identifier(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-005: the keyword sits inside a literal that is joined with + to a
    non-literal, and the unit has no QUOTENAME outside strings (a table of offsets)."""
    pos = _pos(match, line_idx, view)
    if not in_string(view, pos):
        return False
    idx = index(view)
    if idx.operand_after(pos + len(match.group())) == "literal":
        return False
    lo, hi = unit_span(view, line_idx)
    return not idx.has_quotename(lo, hi)


POST_CHECKS.update({
    "tsql_exec_chain_tainted":   _post_exec_chain_tainted,
    "tsql_spexec_chain_tainted": _post_spexec_chain_tainted,
    "tsql_executed_var_tainted": _post_executed_var_tainted,
    "tsql_runs_variable":        _post_runs_variable,
    "tsql_unquoted_identifier":  _post_unquoted_identifier,
})


def build_facts(paths: list[Path]) -> ProjectFacts:
    """Project facts for the T-SQL rules (none until Task 7)."""
    return ProjectFacts()


def scan_paths(paths: list[Path]) -> ScanOutcome:
    return scan_files(paths, RULES, TSQL, build_facts)


def scan_project(root: Path) -> list[SqlHit]:
    return scan_paths(classify_project(root).files_for("tsql")).hits
