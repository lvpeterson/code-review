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
from dataclasses import dataclass
from pathlib import Path

from checks.sqlcode.common import in_string, unit_span
from checks.sqlcode import tsql_errors
from checks.sqlcode.dialect import classify_project
from checks.sqlcode.engine import (
    POST_CHECKS, FileView, ProjectFacts, Rule, ScanOutcome, SqlHit, scan_files,
)
from checks.sqlcode.tsql_dialect import _OBJECT_TYPES, TSQL
from checks.sqlcode.tsql_index import (
    JOIN as _JOIN, RUNNERS, Assignment, Chain, Run, index, parse_chain, register_kind, split_word as _split_word,
)

UNRESOLVED_NOTE = "The concatenation could not be fully resolved; confirm what reaches this string."
JOB_STEP_NOTE = "This job step is passed by position; confirm which argument is @command."
_JOB_STEPS = frozenset(("sp_add_jobstep", "sp_update_jobstep"))
NUMERIC_NOTE = ("Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; "
                "confirm the declared types.")

MAYBE_NOTE = "The string is passed to a procedure that may execute it."
REFERENCE_NOTE = "The name appears here but not as a call the index can place; confirm whether it is run."
PARTIAL_NOTE = "The rest of this statement is added separately; confirm what it does."
NESTED_NOTE = "The keyword is inside a quoted literal in the run text; it may be data or nested dynamic SQL."
COMMENT_NOTE = ("The keyword is inside a comment in the run text; an unknown operand could end the comment, "
                "so confirm whether it runs.")
NOT_START_NOTE = "The keyword is not at the start of a statement in this string; confirm that it is run."
AFTER_CUT_NOTE = ("The text before this was not read (the chain is cut at the length limit), so nothing is "
                  "excused here (GRANT, DENY, REVOKE, sp_configure, a safe job-step value); confirm what this text is.")
EXCUSE_NOTE = ("A comment with an unknown operand sits between GRANT, DENY, REVOKE or sp_configure and the "
               "name, so it is not known that the name is only granted or configured; confirm whether it is called.")

_EXEC_TRIGGER = r"\bEXEC(?:UTE)?\s*\("
# every procedure that runs SQL text (RUNNERS in tsql_index.py)
_SP_TRIGGER = (r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
               r"|add_jobstep|update_jobstep)\b")

# Run-time text can be split over literals: 'DR' + 'OP TABLE ' is DROP TABLE. The engine only
# sees the source, so a trigger for a word in a string lets a join stand between any two
# letters: up to three literal boundaries (`' + N'`, `', '`, `' + N'' + N'`), each with up to
# 120 characters that are not quotes or letters (white space, masked comments, `+`, `,`,
# parentheses, digits) or the words N, CHAR, NCHAR, CONCAT and CONCAT_WS (`' + CHAR(79) + '`,
# `', CONCAT('`). It matches at the first letter, which is the source position of the keyword;
# the post-check then decides from the run text, so a join that is not one (separate call
# arguments, an operand the run text cannot join) rejects the trigger.
_BOUND = r"(?<![\w@$#])"


# What the engine looks for, as patterns on the source. The trigger for a keyword matches at its
# first letter (where the hit is reported). A keyword the trigger cannot see in the source
# (letters made with CHAR(n), a join over more than the bounds above)
# is found from the place where the text is run instead: EXEC( and the runners, which are also
# the triggers of TSQL-INT-004. That trigger only passes for a keyword that the one at the
# first letter cannot see, so a keyword that both can see is reported once, on its own line.
_T_XP = _BOUND + _split_word("xp_cmdshell")
_T_OA = _BOUND + _split_word("sp_OACreate")
_T_JOB = _BOUND + _split_word("sp_add_jobstep") + "|" + _BOUND + _split_word("sp_update_jobstep")
_T_PRIV1 = _BOUND + "(?:" + _split_word("GRANT") + "|" + _split_word("ALTER") + ")"
_T_PRIV2 = _BOUND + "(?:" + _split_word("DROP") + "|" + _split_word("TRUNCATE") + ")"
_SP_NONJOB = r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable)\b"
_SITE = _EXEC_TRIGGER + "|" + _SP_TRIGGER
_SITE_NONJOB = _EXEC_TRIGGER + "|" + _SP_NONJOB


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
         "(?i)" + _T_XP + "|" + _SITE,
         "Do not call xp_cmdshell from application code: it runs commands as the SQL Server "
         + "service account. Use a SQL Agent job step with a proxy, or do the work outside the database.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_name",
         block_note="xp_cmdshell is called here, directly or in SQL text that is run."),

    Rule("TSQL-CMD-002", "Command Execution", "HIGH",
         "sp_OACreate, or a job step that runs CmdExec, PowerShell or ActiveScripting",
         "(?i)" + _T_OA + "|" + _T_JOB + "|" + _SITE_NONJOB,
         "OLE Automation procedures and CmdExec, PowerShell and ActiveScripting job steps run "
         + "code outside the database engine; remove them or restrict who can reach them.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_002",
         block_note="Code outside the database engine is started here."),

    # -- Privilege escalation in dynamic SQL ------------------------------------------
    Rule("TSQL-PRIV-001", "Privilege Escalation", "HIGH",
         "Dynamic SQL grants permissions or changes role membership",
         "(?i)" + _T_PRIV1 + "|" + _SITE,
         "Do not run GRANT, ALTER ROLE or ALTER SERVER ROLE from dynamic SQL built from input; "
         + "grant permissions in deployment scripts.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_001",
         block_note="The SQL text run here changes permissions or role membership."),

    Rule("TSQL-PRIV-002", "Privilege Escalation", "HIGH",
         "Dynamic SQL drops an object or truncates a table",
         "(?i)" + _T_PRIV2 + "|" + _SITE,
         "Do not run DROP or TRUNCATE TABLE from dynamic SQL built from input; validate the "
         + "object name against a list and wrap it in QUOTENAME().",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_002",
         block_note="The SQL text run here drops an object or truncates a table."),

    # -- Error handling and secrets in output (tsql_errors.py): the pattern is one short word and the
    # post-check answers from tables built once per file --------------------------------------------
    Rule("TSQL-EXC-001", "Exception Handling", "HIGH",
         "Empty CATCH block -- swallows every error",
         r"(?i)\bCATCH\b",
         "A CATCH block that does nothing hides failures and security events; re-raise with THROW, "
         + "or log the error and then re-raise.",
         post_check="tsql_catch_empty",
         block_note="The CATCH body is empty once comments, `;`, `SELECT NULL` and `RETURN` are removed."),

    Rule("TSQL-EXC-002", "Exception Handling", "HIGH",
         "CATCH block without THROW, RAISERROR or error logging",
         r"(?i)\bCATCH\b",
         "Catching an error without re-raising or logging it hides the failure; add THROW, a RAISERROR "
         + "with a severity of 11 or more, or a call that logs the error (a procedure with log, error, "
         + "audit or trace as a word in its name, xp_logevent, RAISERROR ... WITH LOG, or an INSERT into a "
         + "log table).",
         confidence="REVIEW",
         post_check="tsql_catch_unsafe",
         block_note="No THROW, effective RAISERROR or logging was found in this CATCH body."),

    Rule("TSQL-EXC-003", "Exception Handling", "MEDIUM",
         "Error text returned to the caller (SELECT, PRINT or an OUTPUT parameter)",
         r"(?i)(?<![\w@$#.])ERROR_(?:MESSAGE|PROCEDURE|LINE)(?![\w@$#])",
         "Return a generic message to the caller and log the detail (ERROR_MESSAGE(), ERROR_PROCEDURE(), "
         + "ERROR_LINE()) on the server; database error text discloses schema, object and query details.",
         post_check="tsql_error_text",
         block_note="ERROR_MESSAGE(), ERROR_PROCEDURE() or ERROR_LINE() reaches the caller here."),

    Rule("TSQL-EXC-004", "Exception Handling", "MEDIUM",
         "BEGIN TRAN in a unit with neither TRY/CATCH nor SET XACT_ABORT ON",
         r"(?i)\bBEGIN\b",
         "Without TRY/CATCH or SET XACT_ABORT ON, a run-time error can leave the transaction open with "
         + "its locks held; set XACT_ABORT ON before BEGIN TRAN, or wrap the transaction in TRY/CATCH.",
         confidence="REVIEW",
         post_check="tsql_begin_tran",
         block_note="No BEGIN TRY and no SET XACT_ABORT ON before it in this unit."),

    Rule("TSQL-LOG-003", "Audit & Logging", "MEDIUM",
         "Secret written to the output, a message or a log table",
         r"(?i)(?<![\w@$#.])(?:PRINT|RAISERROR|THROW|INSERT)(?![\w@$#])",
         "Passwords, tokens and keys end up readable in logs and output; log an identifier or a masked "
         + "value, never the secret.",
         post_check="tsql_secret_output",
         block_note="A secret-named operand is in the output of this statement."),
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
# One run text per chain (Chain.run, built once per file on demand and masked once with
# mask_tsql). Every rule asks the same question of it: where does the keyword sit (code, a
# nested literal or a comment), is an unknown operand beside it, and does the text go on after
# it. The keyword hits of a run text are found once per family and kept in run.memo, keyed by
# the source position of their first character, which is where the engine's trigger matches.
@dataclass(frozen=True)
class _Hit:
    """A keyword in a run text: its offset and end there, and the state: "ok" (code, a whole
    word, nothing unknown beside it), "beside" (code, an unknown operand or the open end
    directly beside it), "partial" (the first part of a keyword pair, then an unknown operand
    or the open end), "nested" (in a literal of the run text) or "comment". `tail` is
    "unknown" or "end" when what follows is unknown, and "" when it is known text."""
    off: int
    end: int
    state: str
    tail: str


# words apart over any comment (raw text). Each alternative is unambiguous, so a text can be
# split in one way only: a block comment ends at its first `*/`, a line comment runs to the end
# of its line or of the text (the lookahead stops `[^\n]*` from giving back characters).
_LOOSE = r"(?:\s|/\*(?:(?!\*/).)*\*/|--[^\n]*(?=\n|\Z))+"
_BLANKS = re.compile(r"\s*")


class _Family:
    """The keywords of one rule. `whole` and `first` are patterns in which `~` is the gap
    between two words: a whole keyword or pair, and the first part of a pair. `more`: the
    keyword alone is not enough (GRANT), so what follows it decides."""

    def __init__(self, key: str, whole: str, trigger: str, first: str | None = None, more: str | None = None,
                 words: tuple = ()):
        flags = re.I | re.S
        self.key = key
        self.words = words             # every keyword as its upper-case words (see _cut_hits)
        self.more = re.compile(more, re.I) if more else None   # keywords that need what follows
        self.visible = re.compile(trigger, re.I)       # the rule's trigger at the first letter
        before, after = r"(?<![\w@$#])(?:", r")(?![\w@$#])"
        self.pair = re.compile(before + whole.replace("~", r"\s+") + after, flags)
        self.edge = re.compile("(?:" + whole.replace("~", r"\s+") + ")" + after[1:], flags)
        self.loose = re.compile(before + whole.replace("~", _LOOSE) + after, flags)
        self.first = self.first_loose = None
        if first:
            tail = r"(?:" + _LOOSE + r")?(?=\x00|\Z)"
            self.first = re.compile(before + first.replace("~", r"\s+") + after, flags)
            self.first_loose = re.compile(before + first.replace("~", _LOOSE) + after + tail, flags)


_MODULE_TYPES = "(?:PROCEDURE|PROC|FUNCTION|TRIGGER|ASSEMBLY)"
_DROP_TYPES = "(?:" + "|".join(sorted(_OBJECT_TYPES, key=lambda t: (-len(t), t))) + ")"
_MODULES = ("PROCEDURE", "PROC", "FUNCTION", "TRIGGER", "ASSEMBLY")
_PRIV_1 = _Family("priv1", "GRANT|ALTER~(?:SERVER~)?ROLE", _T_PRIV1, "ALTER(?:~SERVER)?", more="GRANT",
                  words=(("GRANT",), ("ALTER", "ROLE"), ("ALTER", "SERVER", "ROLE")))
_PRIV_2 = _Family("priv2", "DROP~" + _DROP_TYPES + "|TRUNCATE~TABLE", _T_PRIV2, "DROP|TRUNCATE",
                  words=tuple(("DROP", t) for t in sorted(_OBJECT_TYPES)) + (("TRUNCATE", "TABLE"),))
_INT_4 = _Family("int4", "CREATE~(?:OR~ALTER~)?" + _MODULE_TYPES + "|ALTER~" + _MODULE_TYPES,
                 _EXEC_TRIGGER, "CREATE(?:~OR(?:~ALTER)?)?|ALTER",
                 words=tuple(w for t in _MODULES for w in (("CREATE", t), ("CREATE", "OR", "ALTER", t), ("ALTER", t))))
_XP_CMDSHELL = _Family("xp_cmdshell", "xp_cmdshell", _T_XP, words=(("XP_CMDSHELL",),))
_SP_OACREATE = _Family("sp_oacreate", "sp_OACreate", _T_OA, words=(("SP_OACREATE",),))
_JOBSTEP = _Family("jobstep", "sp_(?:add|update)_jobstep", _T_JOB,
                   words=(("SP_ADD_JOBSTEP",), ("SP_UPDATE_JOBSTEP",)))


def _tail(run: Run, end: int) -> str:
    """What follows `end` in the masked text: "unknown" (only blanks and comments, then an
    unknown operand, or a comment that holds an unknown operand: the operand can end the
    comment and supply the rest of the statement), "end" (only blanks and comments, then the
    open end of the text) or "" (known text, or the closed end of the text)."""
    cm = run.cm
    stop = _BLANKS.match(cm, end).end()
    if stop < len(cm):
        if cm[stop] == "\x00":
            return "unknown"
    elif run.open_end:
        return "end"
    return "unknown" if run.comment_nul(end, stop) else ""


def _word_start(cm: str, i: int) -> int:
    """Where the run of word characters that ends at `i` starts."""
    while i > 0 and (cm[i - 1].isalnum() or cm[i - 1] in "_@$#"):
        i -= 1
    return i


def _cut_hits(run: Run, fam: _Family, c: int, out: dict[int, _Hit]) -> None:
    """See _cut_words: on the comment-masked text (code, also across a comment) and on the raw text
    (a keyword that is itself inside a comment)."""
    _cut_words(run, run.cm, fam, c, out)
    _cut_words(run, run.text, fam, c, out)


def _cut_words(run: Run, cm: str, fam: _Family, c: int, out: dict[int, _Hit]) -> None:
    """The text before `c` (the offset of an unknown piece that stands for text that was not read:
    the cut at the length limit, an operand nested too deep) may end half way through a keyword of
    the family: its last words, the last of them cut short, are the start of a keyword (`DR`, `DROP TA`,
    `ALTER SERVER R`, `xp_cmd`). What was not read can finish it, so that is a partial hit at the
    keyword's first character, where the trigger of the source matches. At most four words are read
    back from `c`, never past a character that is not a blank or a word character."""
    words: list[str] = []
    starts: list[int] = []
    k = c
    while len(words) < 4:
        j = _word_start(cm, k)
        if j == k:
            break
        words.insert(0, cm[j:k].upper())
        starts.insert(0, j)
        m = j
        while m > 0 and cm[m - 1].isspace():
            m -= 1
        if m == j:
            break
        k = m
    for s in range(len(words)):
        seq = words[s:]
        n = len(seq)
        head = tuple(seq[:-1])
        for kw in fam.words:
            if n > len(kw) or head != kw[:n - 1] or not kw[n - 1].startswith(seq[-1]):
                continue
            if n == len(kw) and seq[-1] == kw[-1]:
                continue                        # the whole keyword, not the start of one
            off = starts[s]
            pos = run.src[off]
            if pos >= 0 and pos not in out:
                out[pos] = _Hit(off, c, "partial", "unknown")
            break


def _find(run: Run, fam: _Family) -> dict[int, _Hit]:
    """The keywords of `fam` in the run text, by the source position of their first character.
    The pairs are matched on the comment-masked text (a comment between the words counts as a
    space, an unknown operand never does); a keyword inside a comment is found on the raw
    text, with comments allowed between its words. One pass of each pattern."""
    out: dict[int, _Hit] = {}
    src = run.src

    def add(m: re.Match, tail: str, force: str = "") -> None:
        off, end = m.start(), m.end()
        pos = src[off]
        if pos < 0 or pos in out:
            return
        region, beside = run.where(off, end)
        if region != "code":
            state = region
        elif force:
            state = force
        elif tail:
            state = "partial"
        elif beside or run.comment_nul(off, end):
            state = "beside"          # or a comment that holds an unknown operand between the words
        else:
            state = "ok"
        out[pos] = _Hit(off, end, state, tail)

    for m in fam.pair.finditer(run.cm):
        add(m, _tail(run, m.end()) if fam.more and fam.more.fullmatch(m.group()) else "")
    if run.loose:
        # literals no chain holds, joined as a guess: a keyword that starts a literal after a
        # word character may be the start of its own text (an argument), so it is not dropped
        for p in run.piece_starts:
            if p and (run.text[p - 1].isalnum() or run.text[p - 1] in "_@$#"):
                m = fam.edge.match(run.cm, p)
                if m is not None:
                    add(m, "", "beside")
    if fam.first is not None:
        for m in fam.first.finditer(run.cm):
            tail = _tail(run, m.end())
            if tail or run.comment_nul(m.start(), m.end()):
                add(m, tail)
    for rx in (fam.loose, fam.first_loose):
        if rx is None:
            continue
        for m in rx.finditer(run.text):
            if run.where(m.start(), m.end())[0] != "code":
                tail = _tail(run, m.end()) if rx is fam.first_loose else ""
                if rx is fam.first_loose and not tail:
                    continue
                add(m, tail)
    for c in run.cuts:
        _cut_hits(run, fam, c, out)
    return out


def _hits(run: Run, fam: _Family) -> dict[int, _Hit]:
    got = run.memo.get(fam.key)
    if got is None:
        got = run.memo[fam.key] = _find(run, fam)
    return got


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


def _find_hit(match: re.Match, line_idx: int, view: FileView, fam: _Family):
    """(run, hit) for the trigger: the keyword of `fam` that begins at the trigger's
    position in its run text. (None, None) when the string has no run text or the position
    cannot be placed in it (the caller keeps the trigger as REVIEW); (run, None) when no
    keyword of the family begins there (the caller drops the trigger)."""
    pos = _pos(match, line_idx, view)
    run = index(view).run_at(pos, line_idx)
    if run is None or pos not in run.by_src:
        return None, None
    hit = _hits(run, fam).get(pos)
    if hit is None and run.after_cut:
        # the trigger of the source matched in text after a cut, where what joins the letters (parentheses,
        # CHAR(n), CONCAT) was not read: it is not known that this is no keyword
        return None, None
    return run, hit


_SITE_WORD = re.compile(r"exec(?:ute)?|sp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
                        r"|add_jobstep|update_jobstep)")


def _is_site(match: re.Match) -> bool:
    """The trigger is the place where text is run (EXEC( or a runner), not the keyword."""
    return _SITE_WORD.fullmatch(re.sub(r"[^a-z_]", "", match.group().lower())) is not None


def _site_hit(match: re.Match, line_idx: int, view: FileView, fam: _Family):
    """(run, hit, positional job step) for the first keyword of `fam` in the text that this
    EXEC( or runner runs directly, and that the rule's own trigger cannot see in the source
    (see _T_XP). None when there is none; the list is made once per run text."""
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        if not chain.segs:
            continue
        run = chain.run(False)
        key = ("unseen", fam.key)
        unseen = run.memo.get(key)
        if unseen is None:
            cm = view.joined_cm
            unseen = run.memo[key] = [h for pos, h in _hits(run, fam).items()
                                      if fam.visible.match(cm, pos) is None]
        if unseen:
            return run, unseen[0], positional
    return None


def _where_note(view: FileView, run: Run, hit: _Hit) -> bool:
    """Set the REVIEW note for where the keyword is; True when it is not a plain keyword in
    code (a nested literal, a comment, a part of a pair, an unknown operand beside it)."""
    if hit.state == "nested":
        view.review_note = NESTED_NOTE
    elif hit.state == "comment":
        view.review_note = COMMENT_NOTE
    elif hit.state in ("partial", "beside"):
        view.review_note = PARTIAL_NOTE
    else:
        if not run.conclusive and view.review_note is None:
            view.review_note = UNRESOLVED_NOTE
        return False
    return True


_QUAL = r"(?:[\[\"]?[\w$#@]*[\]\"]?\s*\.\s*){0,3}[\[\"]?"
_CALL_PREFIX = re.compile(r"\bEXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?" + _QUAL + r"\Z", re.I)
_CALL_HEAD = re.compile(r"\s*(?:EXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?)?" + _QUAL, re.I)
# sp_configure's first argument (or @configname) is what the name follows, nothing else between
_SPCFG_NAME = re.compile(r"\bsp_configure\s+(?:@configname\s*=\s*)?\Z", re.I)
_SPCFG_LITERAL = re.compile(r"\bsp_configure\s+(?:@configname\s*=\s*)?N?\Z", re.I)
_GDR_FIRST = re.compile(r"\s*(?:GRANT|DENY|REVOKE)\b", re.I)
_BLANK = re.compile(r"\s*")
_NEAR = 240              # characters of the masked text read before a keyword


def _sp_configure_option(idx, pos: int, name: str) -> bool:
    """The name in code is the first argument or @configname of sp_configure and nothing
    else."""
    call = idx.call_at(pos)
    if call is None or call.name != "sp_configure" or call.dots >= 3 or pos < call.args_start:
        return False
    arg = idx.arg_at(call, pos)
    if arg is None:
        return False
    args = idx.args(call)
    if not ((args and args[0] is arg and arg.name is None) or arg.name == "@configname"):
        return False
    return idx.view.joined_cm[arg.start:arg.end].strip().strip("[]\"").lower() == name.lower()


def _configure_option_in(run: Run, hit: _Hit, name: str) -> bool | None:
    """In run text: the name is the first argument or @configname of sp_configure, bare or as
    the whole content of one literal, with nothing else between them (True). None: it would be, but
    a comment between them holds an unknown operand, which can end the comment and put anything there."""
    if hit.state == "ok":
        m = _SPCFG_NAME.search(run.fm, max(0, hit.off - _NEAR), hit.off)
        if m is None:
            return False
        return None if run.comment_nul(m.start(), hit.off) else True
    if hit.state != "nested":
        return False
    q, close = run.literal_span(hit.off)
    if run.cm[q + 1:close].strip().strip("[]\"").lower() != name.lower():
        return False
    m = _SPCFG_LITERAL.search(run.fm, max(0, q - _NEAR), q)
    if m is None:
        return False
    return None if run.comment_nul(m.start(), q) else True


def _name_call(match: re.Match, line_idx: int, view: FileView, fam: _Family, name: str) -> bool:
    """TSQL-CMD-001 and the sp_OACreate half of TSQL-CMD-002: `name` is called, in code
    or in text that is run. A GRANT, DENY or REVOKE of it and an sp_configure option do not
    count; a reference that is not a call the index can place is kept as REVIEW. A name in a
    nested literal, in a comment or with an unknown operand beside it is never dropped."""
    idx = index(view)
    if _is_site(match):
        found = _site_hit(match, line_idx, view, fam)
        if found is None:
            return False
        run, hit, positional = found
        return _judge_name(view, idx, run, hit, name, "executed", None, positional)
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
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
        if _sp_configure_option(idx, pos, name):
            return False
        view.review_note = REFERENCE_NOTE
        return True
    run, hit = _find_hit(match, line_idx, view, fam)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_name(view, idx, run, hit, name, ctx, pos, False)


def _after_cut(view: FileView, run: Run) -> bool:
    """An excuse would drop this hit: keep it (REVIEW, with its note) when the run text starts after a
    cut, because what comes before it could change what the text is. False: the excuse applies."""
    if run.after_cut:
        view.review_note = AFTER_CUT_NOTE
        return True
    return False


def _judge_name(view: FileView, idx, run: Run, hit: _Hit, name: str, ctx: str, pos: int | None,
                positional: bool) -> bool:
    """The name `hit` in the run text: nested, comment, or with an unknown operand beside it
    (REVIEW, never dropped); a GRANT, DENY or REVOKE of it, or an sp_configure option (dropped);
    a call (kept), otherwise a reference that may not be a call (REVIEW)."""
    blocked = False                  # an excuse that a comment with an unknown operand stops
    if hit.state == "nested":
        cfg = _configure_option_in(run, hit, name)
        if cfg:
            return _after_cut(view, run)
        blocked = cfg is None
    if _where_note(view, run, hit):
        return True
    start, _end = run.statement(hit.off)
    g = _GDR_FIRST.match(run.fm, start, hit.off)
    if g is not None:
        if not run.comment_nul(g.end(), hit.off):
            return _after_cut(view, run)
        blocked = True
    cfg = _configure_option_in(run, hit, name)
    if cfg:
        return _after_cut(view, run)
    if blocked or cfg is None:
        view.review_note = EXCUSE_NOTE      # kept: it is REVIEW even when the name looks like a call
        return True
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    elif not (_CALL_PREFIX.search(run.fm, max(start, hit.off - _NEAR), hit.off)
              or _CALL_HEAD.fullmatch(run.fm, start, hit.off)):
        view.review_note = REFERENCE_NOTE
    elif positional:
        view.review_note = JOB_STEP_NOTE
    elif pos is not None:
        _job_step_note(idx, pos, view)
    return True


def _post_cmd_name(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-001: xp_cmdshell is called."""
    return _name_call(match, line_idx, view, _XP_CMDSHELL, "xp_cmdshell")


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
    unit: a dangerous literal, then anything that is not a literal, then only safe literals.
    It is safe only when every use of it in the unit is a declaration, a literal assignment
    or a job-step argument (a FETCH INTO, OUTPUT, EXEC @v =, a right side or a condition
    keeps the hit)."""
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
            if idx.other_use(var, lo, hi):
                verdicts.append("unknown")
            elif idx.assignment_matching(var, lo, hi, "subsystem_assign") is not None:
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


# one way to split the blanks (the old `\s*N?'*\s*` could split a run of blanks in n ways: quadratic)
# a value that starts with `N'` and then has no word (an unknown operand, the end of the text) is no value: `(?!N?')`
# stops the N of `N'` from being read as the value
_SUBSYSTEM_TEXT = re.compile(r"@subsystem\s*=\s*(?:N?'+\s*[\[\"]?|(?!N?')[\[\"]?)(\w+)", re.I)


def _post_cmd_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-002: sp_OACreate is called, or a job step runs CmdExec, PowerShell or
    ActiveScripting (a variable is followed; one that cannot be resolved stays)."""
    named = match.group()
    job = re.match(r"sp_(?:add|upd)", named, re.I) is not None
    if not job and "'" in named:                  # a name split over literals: read the run text
        job = _find_hit(match, line_idx, view, _JOBSTEP)[1] is not None
    if not job and _is_site(match):               # a run site: sp_OACreate, then a job step
        if _name_call(match, line_idx, view, _SP_OACREATE, "sp_OACreate"):
            return True
        found = _site_hit(match, line_idx, view, _JOBSTEP)
        if found is None:
            return False
        run, hit, positional = found
        if positional:
            view.review_note = JOB_STEP_NOTE
        return _judge_jobstep(view, run, hit, "executed")
    if not job:                                   # sp_OACreate
        return _name_call(match, line_idx, view, _SP_OACREATE, "sp_OACreate")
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
    run, hit = _find_hit(match, line_idx, view, _JOBSTEP)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_jobstep(view, run, hit, ctx)


def _judge_jobstep(view: FileView, run: Run, hit: _Hit, ctx: str) -> bool:
    """A job step in the run text: where it is, then the @subsystem in its own statement."""
    if _where_note(view, run, hit):
        return True
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    # the @subsystem of this job step: in its own statement of the run text, where the
    # literal that holds it is visible (a later statement does not excuse this one)
    _start, stmt_end = run.statement(hit.off)
    m = _SUBSYSTEM_TEXT.search(run.cm, hit.end, max(stmt_end, hit.end))
    if m is None or m.group(1).lower() in _SUBSYSTEMS:
        return True
    # a safe value only if nothing unknown can change it: no comment between `@subsystem`
    # and the value that holds an unknown operand (it can end the comment and add more), and
    # no unknown operand right after the word (`N'Cmd' + @p` is `Cmd` and more)
    nxt = run.cm[m.end():m.end() + 1]
    if run.comment_nul(m.start(), m.end()) or nxt == "\x00":
        return True
    return _after_cut(view, run)


def _keyword_gate(match: re.Match, line_idx: int, view: FileView, fam: _Family) -> bool:
    """A statement keyword in executed text. A keyword in a nested literal or a comment of
    the run text, one with an unknown operand beside it or the first part of a pair followed by
    something unknown, and one that does not start a statement of the masked run text
    (`tsql_statement_spans`) are kept as REVIEW with their note."""
    if _is_site(match):
        found = _site_hit(match, line_idx, view, fam)
        if found is None:
            return False
        run, hit, positional = found
        if positional:
            view.review_note = JOB_STEP_NOTE
        return _judge_keyword(view, run, hit)
    if not _gate(match, line_idx, view, False):
        return False
    run, hit = _find_hit(match, line_idx, view, fam)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_keyword(view, run, hit)


def _judge_keyword(view: FileView, run: Run, hit: _Hit) -> bool:
    """Set the REVIEW note for a keyword that is not plain code or does not start a statement
    of the masked run text (`tsql_statement_spans`); always kept."""
    if not _where_note(view, run, hit) and view.review_note is None:
        start, _end = run.statement(hit.off)
        if _BLANK.fullmatch(run.fm, start, hit.off) is None:
            view.review_note = NOT_START_NOTE
    return True


def _post_priv_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-001: GRANT, ALTER ROLE or ALTER SERVER ROLE in executed text."""
    return _keyword_gate(match, line_idx, view, _PRIV_1)


def _post_priv_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-002: DROP <object type> or TRUNCATE TABLE in executed text."""
    return _keyword_gate(match, line_idx, view, _PRIV_2)


# -- TSQL-INT-004 ---------------------------------------------------------------------
def _ddl_state(chain: Chain, open_end: bool = False) -> str | None:
    """How the run text of the chain has CREATE [OR ALTER] or ALTER followed by PROC,
    PROCEDURE, FUNCTION, TRIGGER or ASSEMBLY (a comment between the words counts as a space,
    an unknown operand never does): "plain" (in code, nothing unknown beside it), "partial"
    (CREATE, CREATE OR or ALTER followed by an unknown operand or the open end, or a whole
    pair with an unknown operand beside it), "nested" (in a literal of the run text),
    "comment", or None. The first of these that applies in that order, on the run text of
    the chain (built once)."""
    run = chain.run(open_end)
    up = chain.runtext.upper()
    if "CREATE" not in up and "ALTER" not in up and not run.cuts and not chain.tail_kw:
        return None
    states = {h.state for h in _hits(run, _INT_4).values()}
    for want, name in (("ok", "plain"), ("partial", "partial"), ("beside", "partial"),
                       ("nested", "nested"), ("comment", "comment")):
        if want in states:
            return name
    # CREATE or ALTER written after the cut, where the text is not read: it may be a module
    return "partial" if chain.tail_kw else None


def _ends_partial(chain: Chain) -> bool:
    """The run text of the chain, with an open end, ends in CREATE, CREATE OR ALTER or ALTER
    (the rest is added by another assignment), or has an unknown operand (or a comment that
    holds one) right after it: the first part of a pair is followed by unknown text either
    way, and an operand that is no taint on its own (`QUOTENAME(@x)`) must not hide it."""
    up = chain.runtext.upper()
    if "CREATE" not in up and "ALTER" not in up:
        return False
    return any(h.tail for h in _hits(chain.run(True), _INT_4).values())


def _module_ddl(a: Assignment) -> bool:
    return _ddl_state(a.chain, True) in ("plain", "nested", "comment")


def _module_ddl_tainted(a: Assignment) -> bool:
    return a.chain.tainted and _ddl_state(a.chain, True) is not None


def _module_partial_end(a: Assignment) -> bool:
    return _ends_partial(a.chain)


register_kind("module_ddl", _module_ddl)
register_kind("module_ddl_tainted", _module_ddl_tainted)
register_kind("module_partial_end", _module_partial_end)


def _int_report(view: FileView, chain: Chain, state: str | None) -> bool:
    if not _report(view, chain):
        return False
    if state == "nested":
        view.review_note = NESTED_NOTE
    elif state == "comment":
        view.review_note = COMMENT_NOTE
    elif state == "partial":
        view.review_note = PARTIAL_NOTE
    return True


def _post_dynamic_module(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INT-004: the SQL text run here (EXEC( ) or any runner) is a tainted chain with a
    CREATE/ALTER of a module, directly or through a variable: one assignment that has both,
    or a CREATE literal (or a CREATE that ends the literal) in one assignment and a tainted
    one in another (`SET @s = N'CREATE PROC p AS '; SET @s += @body`), or `EXEC(@ddl + @body)`.
    CREATE or ALTER followed by an unknown operand, a keyword inside a quoted literal or a
    comment, and one with an unknown operand beside it are REVIEW."""
    idx = index(view)
    lo = hi = None
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        st = _ddl_state(chain)
        if chain.tainted and st and _int_report(view, chain, st):
            return _keep(view, positional)
        for var in idx.range_vars(start, end):
            if lo is None:
                lo, hi = unit_span(view, line_idx)
            a = idx.assignment_matching(var, lo, hi, "module_ddl_tainted")
            if a is not None:
                sa = _ddl_state(a.chain, idx.is_open(var, lo, hi))
                if sa and _int_report(view, a.chain, sa):
                    return _keep(view, positional)
            d = idx.assignment_matching(var, lo, hi, "module_ddl")
            # a text that ends in CREATE continues only when the variable is extended or is one of
            # several operands (the end is open): run alone, nothing follows it
            partial_end = None
            if d is None and idx.is_open(var, lo, hi):
                partial_end = idx.assignment_matching(var, lo, hi, "module_partial_end")
            if d is not None or partial_end is not None:
                t = idx.tainted_assignment(var, lo, hi)
                use = d if d is not None else partial_end
                sd = _ddl_state(use.chain, idx.is_open(var, lo, hi)) if d is not None else "partial"
                if sd is None:
                    sd = "partial"
                if t is not None and _int_report(view, t.chain, sd if sd != "plain" else None):
                    return _keep(view, positional)
                if chain.tainted and _int_report(view, chain, sd if sd != "plain" else None):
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
    "tsql_catch_empty":          tsql_errors.post_catch_empty,
    "tsql_catch_unsafe":         tsql_errors.post_catch_unsafe,
    "tsql_error_text":           tsql_errors.post_error_text,
    "tsql_begin_tran":           tsql_errors.post_begin_tran,
    "tsql_secret_output":        tsql_errors.post_secret_output,
})


def build_facts(paths: list[Path]) -> ProjectFacts:
    """Project facts for the T-SQL rules (none until Task 7)."""
    return ProjectFacts()


def scan_paths(paths: list[Path]) -> ScanOutcome:
    return scan_files(paths, RULES, TSQL, build_facts)


def scan_project(root: Path) -> list[SqlHit]:
    return scan_paths(classify_project(root).files_for("tsql")).hits
