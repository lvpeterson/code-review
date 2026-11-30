"""T-SQL rule set: the Rule list, the post-checks they name, and scan_project.
The injection rules (TSQL-INJ-001..005) know EXEC( ), sp_executesql and the variables
that feed them; the table behind them is in tsql_index.py. TSQL-INT-004 reads the SQL text
for CREATE/ALTER of a module; TSQL-CMD-* and TSQL-PRIV-* read inside strings, and ask the
index what happens to the string (string_context: code, executed, maybe or inert). The
engine is in engine.py and the profile in tsql_dialect.py.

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
from checks.sqlcode.tsql_dialect import _OBJECT_TYPES, TSQL
from checks.sqlcode.tsql_index import RUNNERS, Assignment, Chain, index, parse_chain, register_kind

UNRESOLVED_NOTE = "The concatenation could not be fully resolved; confirm what reaches this string."
JOB_STEP_NOTE = "This job step is passed by position; confirm which argument is @command."
_JOB_STEPS = frozenset(("sp_add_jobstep", "sp_update_jobstep"))
NUMERIC_NOTE = ("Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; "
                "confirm the declared types.")

MAYBE_NOTE = "The string is passed to a procedure that may execute it."
REFERENCE_NOTE = "The name appears here but not as a call the index can place; confirm whether it is run."
NOT_START_NOTE = "The keyword is not at the start of a statement in this string; confirm that it is run."

_EXEC_TRIGGER = r"\bEXEC(?:UTE)?\s*\("
# every procedure that runs SQL text (RUNNERS in tsql_index.py)
_SP_TRIGGER = (r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
               r"|add_jobstep|update_jobstep)\b")

# Run-time text can be split over literals: 'DR' + 'OP TABLE ' is DROP TABLE. A trigger for
# a word in a string lets a join (`' + N'`, any whitespace or masked comment around the +)
# stand between any two letters; the post-check then reads the text with the joins removed.
_JOIN = r"(?:'\s{0,30}\+\s{0,30}N?')?"
_BOUND = r"(?<![\w@$#])"


def _split_word(word: str) -> str:
    return _JOIN.join(re.escape(c) for c in word)


RULES: list[Rule] = [
    # -- Code integrity (before the injection rules: it wins the line) -----------------
    Rule("TSQL-INT-004", "Code Integrity", "HIGH",
         "Dynamic CREATE or ALTER of a procedure, function, trigger or assembly",
         "(?i)" + _EXEC_TRIGGER + "|" + _SP_TRIGGER,
         "Do not build the text of a module from input at run time; deploy modules from "
         + "source control. If a name must be dynamic, validate it against a list and wrap it "
         + "in QUOTENAME().",
         match_statement=True,
         post_check="tsql_dynamic_module",
         block_note="The SQL text run here creates or alters a module and joins a non-literal operand."),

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

    # -- Command execution ------------------------------------------------------------
    Rule("TSQL-CMD-001", "Command Execution", "HIGH",
         "xp_cmdshell runs an operating-system command",
         "(?i)" + _BOUND + _split_word("xp_cmdshell"),
         "Do not call xp_cmdshell from application code: it runs commands as the SQL Server "
         + "service account. Use a SQL Agent job step with a proxy, or do the work outside the database.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_name",
         block_note="xp_cmdshell is called here, directly or in SQL text that is run."),

    Rule("TSQL-CMD-002", "Command Execution", "HIGH",
         "sp_OACreate, or a job step that runs CmdExec, PowerShell or ActiveScripting",
         "(?i)" + _BOUND + _split_word("sp_OACreate") + r"|\bsp_(?:add|update)_jobstep\b",
         "OLE Automation procedures and CmdExec, PowerShell and ActiveScripting job steps run "
         + "code outside the database engine; remove them or restrict who can reach them.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_002",
         block_note="Code outside the database engine is started here."),

    # -- Privilege escalation in dynamic SQL ------------------------------------------
    Rule("TSQL-PRIV-001", "Privilege Escalation", "HIGH",
         "Dynamic SQL grants permissions or changes role membership",
         "(?i)" + _BOUND + "(?:" + _split_word("GRANT") + "|" + _split_word("ALTER") + ")",
         "Do not run GRANT, ALTER ROLE or ALTER SERVER ROLE from dynamic SQL built from input; "
         + "grant permissions in deployment scripts.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_001",
         block_note="The SQL text run here changes permissions or role membership."),

    Rule("TSQL-PRIV-002", "Privilege Escalation", "HIGH",
         "Dynamic SQL drops an object or truncates a table",
         "(?i)" + _BOUND + "(?:" + _split_word("DROP") + "|" + _split_word("TRUNCATE") + ")",
         "Do not run DROP or TRUNCATE TABLE from dynamic SQL built from input; validate the "
         + "object name against a list and wrap it in QUOTENAME().",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_002",
         block_note="The SQL text run here drops an object or truncates a table."),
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


# -- Strings: what happens to the text a keyword sits in (string_context) -----------
_COMMENT_TOK = re.compile(r"/\*|\*/|--[^\n]*")
_JOIN_RE = re.compile(r"'[ \t\r\n]{0,30}\+[ \t\r\n]{0,30}N?'", re.I)
_WINDOW = 600            # characters of text read after a trigger
_FRAGMENT = 300          # characters of the string read before it


def _strip_comments(text: str) -> str:
    """`text` with `--` and (nesting) `/* */` comments replaced by one space each. A
    comment that is not closed runs to the end. One pass."""
    out: list[str] = []
    depth = last = 0
    for m in _COMMENT_TOK.finditer(text):
        tok = m.group()
        if depth:
            if tok == "/*":
                depth += 1
            elif tok == "*/":
                depth -= 1
                if not depth:
                    last = m.end()
            continue
        if tok == "*/":
            continue
        out.append(text[last:m.start()])
        out.append(" ")
        if tok == "/*":
            depth = 1
        else:
            last = m.end()
    if not depth:
        out.append(text[last:])
    return "".join(out)


def _runtime(view: FileView, pos: int, width: int = _WINDOW) -> str:
    """The text from `pos` as it is at run time: the joins between literals and the
    comments are removed (`'DR' + 'OP TABLE'` reads DROP TABLE)."""
    return _strip_comments(_JOIN_RE.sub("", view.joined_cm[pos:pos + width]))


def _context(match: re.Match, line_idx: int, view: FileView) -> str:
    """code, executed, maybe or inert for the trigger; the unit is only looked up when the
    answer needs the variables of the unit."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    route = idx.string_route(pos)
    if route != "unit":
        return route
    lo, hi = unit_span(view, line_idx)
    return idx.string_context(pos, lo, hi)


def _job_step_note(idx, pos: int, view: FileView) -> None:
    """A string that is a job-step command passed by position is REVIEW with JOB_STEP_NOTE."""
    call = idx.call_at(pos)
    if call is not None and call.name in _JOB_STEPS:
        arg = idx.arg_at(call, pos)
        if arg is not None and arg.name is None:
            view.review_note = JOB_STEP_NOTE


def _gate(match: re.Match, line_idx: int, view: FileView, live: bool) -> bool:
    """Keep a trigger that is in code (when `live`) or in executed text; a string that may
    be executed is kept as REVIEW with MAYBE_NOTE; an inert one is dropped."""
    ctx = _context(match, line_idx, view)
    if ctx == "inert" or (ctx == "code" and not live):
        return False
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    elif ctx == "executed":
        _job_step_note(index(view), _pos(match, line_idx, view), view)
    return True


def _post_live(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """A trigger in code or in executed text (see _gate)."""
    return _gate(match, line_idx, view, True)


def _post_executed_string(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """A trigger in executed text only (see _gate)."""
    return _gate(match, line_idx, view, False)


def _fragment(view: FileView, pos: int) -> tuple[str, bool]:
    """(the text of the string before `pos`, back to the last ';' with comments removed;
    whether that is the start of a statement: the string start, or a ';', was reached)."""
    span = index(view).string_span(pos)
    if span is None:
        return "", False
    lo = max(span[0] + 1, pos - _FRAGMENT)
    frag = _strip_comments(view.joined_cm[lo:pos])
    semi = frag.rfind(";")
    if semi >= 0:
        return frag[semi + 1:], True
    return frag, lo == span[0] + 1


_QUAL = r"(?:[\[\"]?[\w$#@]*[\]\"]?\s*\.\s*){0,3}[\[\"]?"
_CALL_PREFIX = re.compile(r"(?:\bEXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?" + _QUAL + r"$)", re.I)
_CALL_BARE = re.compile(r"\s*" + _QUAL + r"$", re.I)
_SP_CONFIGURE = re.compile(r"\bsp_configure\b[^;,()]{0,80}$", re.I)
_GDR_FIRST = re.compile(r"\s*(?:GRANT|DENY|REVOKE)\b", re.I)
_STMT_START = re.compile(r"(?:^|[)]|\b(?:BEGIN|ELSE|TRY|CATCH)\b)\s*$", re.I)


def _keyword_at(view: FileView, pos: int, word: str) -> bool:
    """`word` (a regex) starts the run-time text at `pos`, and is not followed by a name
    character."""
    return re.match("(?:" + word + r")(?![\w@$#])", _runtime(view, pos), re.I) is not None


def _name_call(match: re.Match, line_idx: int, view: FileView, name: str) -> bool:
    """TSQL-CMD-001 and the sp_OACreate half of TSQL-CMD-002: `name` is called, in code
    or in text that is run. A GRANT, DENY or REVOKE of it and an sp_configure option do not
    count; a reference that is not a call the index can place is kept as REVIEW."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert" or not _keyword_at(view, pos, name):
        return False
    if ctx == "code":
        tok = idx.token_at(pos)
        if tok is None or tok[1] not in (name.upper(), "[" + name.upper() + "]", '"' + name.upper() + '"'):
            return False
        if idx.statement_head(pos) in _GRANT_WORDS:
            return False
        call = idx.call_at(pos)
        if call is not None and call.name == name.lower() and call.pos <= pos < call.args_start:
            return True
        if call is not None and pos >= call.args_start and call.name == "sp_configure" and call.dots < 3:
            return False
        view.review_note = REFERENCE_NOTE
        return True
    frag, at_start = _fragment(view, pos)
    if at_start and _GDR_FIRST.match(frag):
        return False
    if _SP_CONFIGURE.search(frag):
        return False
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    elif not (_CALL_PREFIX.search(frag) or (at_start and _CALL_BARE.match(frag))):
        view.review_note = REFERENCE_NOTE
    else:
        _job_step_note(idx, pos, view)
    return True


def _post_cmd_name(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-001: xp_cmdshell is called."""
    return _name_call(match, line_idx, view, "xp_cmdshell")


_SUBSYSTEMS = frozenset(("cmdexec", "powershell", "activescripting"))
_ALL_SUBSYSTEMS = _SUBSYSTEMS | {"distribution", "snapshot", "logreader", "merge", "queuereader",
                                 "analysisquery", "analysiscommand", "ssis", "tsql"}
_LITERAL_RE = re.compile(r"N?'(?:[^']|'')*'", re.I | re.S)


def _all_literals(a: Assignment) -> bool:
    ops = a.chain.operands
    return bool(ops) and all(_LITERAL_RE.fullmatch(o) is not None for o in ops)


def _literal_assign(a: Assignment) -> bool:
    return _all_literals(a)


def _nonliteral_assign(a: Assignment) -> bool:
    return not _all_literals(a)


def _subsystem_assign(a: Assignment) -> bool:
    return _all_literals(a) and a.chain.joined.strip().lower() in _SUBSYSTEMS


register_kind("literal_assign", _literal_assign)
register_kind("nonliteral_assign", _nonliteral_assign)
register_kind("subsystem_assign", _subsystem_assign)


def _subsystem_verdict(view: FileView, line_idx: int, call) -> str:
    """"danger", "unknown" or "safe" for the @subsystem of a job step: named, or any
    unnamed argument at position 3 or 4. A variable is followed to its assignments in the
    unit: a dangerous literal, then anything that is not a literal, then only safe literals."""
    idx = index(view)
    args = idx.args(call)
    named = idx.arg(call, "@subsystem", None)
    cands = [named] if named is not None else [a for i, a in enumerate(args) if i in (3, 4) and a.name is None]
    if named is None:
        # unnamed: a literal that is a subsystem name (at 3 or 4) is the subsystem, so the other
        # position holds the step name or the command
        for a in cands:
            m = _LITERAL_RE.fullmatch(view.joined_cm[a.start:a.end].strip())
            if m is not None:
                val = m.group()[m.group().index("'") + 1:-1].strip().lower()
                if val in _ALL_SUBSYSTEMS:
                    return "danger" if val in _SUBSYSTEMS else "safe"
    verdicts = []
    lo = hi = None
    for a in cands:
        text = view.joined_cm[a.start:a.end].strip()
        if _LITERAL_RE.fullmatch(text) is not None:
            verdicts.append("danger" if text[text.index("'") + 1:-1].strip().lower() in _SUBSYSTEMS else "safe")
        elif re.fullmatch(r"[\[\"]?\w+[\]\"]?", text) and not text.startswith("@"):
            verdicts.append("danger" if text.strip('[]"').lower() in _SUBSYSTEMS else "safe")
        elif re.fullmatch(r"@\w+", text):
            if lo is None:
                lo, hi = unit_span(view, line_idx)
            var = text.lower()
            if idx.assignment_matching(var, lo, hi, "subsystem_assign") is not None:
                verdicts.append("danger")
            elif idx.assignment_matching(var, lo, hi, "nonliteral_assign") is not None:
                verdicts.append("unknown")
            elif idx.assignment_matching(var, lo, hi, "literal_assign") is not None:
                verdicts.append("safe")
            else:
                verdicts.append("unknown")
        elif named is not None:
            verdicts.append("unknown")           # a computed @subsystem
        # an unnamed expression at position 3 or 4 is a command, not a subsystem name
    if "danger" in verdicts:
        return "danger"
    return "unknown" if "unknown" in verdicts else "safe"


_SUBSYSTEM_TEXT = re.compile(r"@subsystem\s*=\s*N?'*\s*[\[\"]?(\w+)", re.I)


def _post_cmd_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-002: sp_OACreate is called, or a job step runs CmdExec, PowerShell or
    ActiveScripting (a variable is followed; one that cannot be resolved stays)."""
    word = re.sub(r"[^A-Za-z_]", "", match.group()).lower()
    if word == "sp_oacreate":
        return _name_call(match, line_idx, view, "sp_OACreate")
    idx = index(view)
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
        return False
    if ctx == "code":
        if idx.statement_head(pos) in _GRANT_WORDS:
            return False
        call = _own_call(idx, pos, match)
        if call is None:
            view.review_note = REFERENCE_NOTE
            return True
        return _subsystem_verdict(view, line_idx, call) != "safe"
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    m = _SUBSYSTEM_TEXT.search(_runtime(view, pos))
    return not (m is not None and m.group(1).lower() not in _SUBSYSTEMS)


def _keyword_gate(match: re.Match, line_idx: int, view: FileView, word: str) -> bool:
    """A statement keyword (a regex over the run-time text) in executed text. A keyword
    that does not start a statement in the string is kept as REVIEW."""
    pos = _pos(match, line_idx, view)
    if not _gate(match, line_idx, view, False) or not _keyword_at(view, pos, word):
        return False
    if view.review_note is None:
        frag, at_start = _fragment(view, pos)
        if not ((at_start and not frag.strip()) or _STMT_START.search(frag)):
            view.review_note = NOT_START_NOTE
    return True


def _post_priv_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-001: GRANT, ALTER ROLE or ALTER SERVER ROLE in executed text."""
    return _keyword_gate(match, line_idx, view, r"GRANT|ALTER\s+(?:SERVER\s+)?ROLE")


_DROP_WORD = "DROP\\s+(?:" + "|".join(sorted(_OBJECT_TYPES)) + ")|TRUNCATE\\s+TABLE"


def _post_priv_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-002: DROP <object type> or TRUNCATE TABLE in executed text."""
    return _keyword_gate(match, line_idx, view, _DROP_WORD)


# -- TSQL-INT-004 ---------------------------------------------------------------------
_MODULE_RE = re.compile(r"\b(?:CREATE\s+(?:OR\s+ALTER\s+)?|ALTER\s+)(?:PROC|PROCEDURE|FUNCTION|TRIGGER|ASSEMBLY)\b",
                        re.I)


def _has_module_ddl(chain: Chain) -> bool:
    """The literals of the chain, as they are at run time, hold CREATE [OR ALTER] or ALTER
    followed by PROC, PROCEDURE, FUNCTION, TRIGGER or ASSEMBLY (comments, line breaks and a
    keyword split over two literals are seen through)."""
    text = chain.joined
    up = text.upper()
    if "CREATE" not in up and "ALTER" not in up:
        return False
    return _MODULE_RE.search(_strip_comments(text)) is not None


def _module_ddl(a: Assignment) -> bool:
    return _has_module_ddl(a.chain)


def _module_ddl_tainted(a: Assignment) -> bool:
    return a.chain.tainted and _has_module_ddl(a.chain)


register_kind("module_ddl", _module_ddl)
register_kind("module_ddl_tainted", _module_ddl_tainted)


def _post_dynamic_module(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INT-004: the SQL text run here (EXEC( ) or any runner) is a tainted chain with a
    CREATE/ALTER of a module, directly or through a variable: one assignment that has both,
    or a CREATE literal in one assignment and a tainted one in another (`SET @s = N'CREATE
    PROC p AS '; SET @s += @body`), or `EXEC(@ddl + @body)`."""
    idx = index(view)
    lo = hi = None
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        if chain.tainted and _has_module_ddl(chain) and _report(view, chain):
            return _keep(view, positional)
        for var in idx.range_vars(start, end):
            if lo is None:
                lo, hi = unit_span(view, line_idx)
            a = idx.assignment_matching(var, lo, hi, "module_ddl_tainted")
            if a is not None and _report(view, a.chain):
                return _keep(view, positional)
            if idx.assignment_matching(var, lo, hi, "module_ddl") is not None:
                t = idx.tainted_assignment(var, lo, hi)
                if t is not None and _report(view, t.chain):
                    return _keep(view, positional)
                if chain.tainted and _report(view, chain):
                    return _keep(view, positional)
    return False


POST_CHECKS.update({
    "tsql_live":                 _post_live,
    "tsql_executed_string":      _post_executed_string,
    "tsql_cmd_name":             _post_cmd_name,
    "tsql_cmd_002":              _post_cmd_002,
    "tsql_priv_001":             _post_priv_001,
    "tsql_priv_002":             _post_priv_002,
    "tsql_dynamic_module":       _post_dynamic_module,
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
