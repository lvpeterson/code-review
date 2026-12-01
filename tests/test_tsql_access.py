"""T-SQL access control and credential rules (TSQL-AUTHZ-001..005, TSQL-CRED-001..003) and the project facts
(build_facts): the brief's named tests, then one test per form that earlier tasks lost findings on. The
spec rows and cases are in tsql_cases.py; random tests are in test_tsql_access_random.py and growth tests
in test_tsql_growth_access.py."""
from __future__ import annotations

from pathlib import Path

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from tsql_access_forms import FORMS
from tsql_cases import hits, ids, one, proc, rule_by_id

TEST = "IF SESSION_CONTEXT(N'role') = 'admin' SELECT 1;\nGO\n"


def _set(key, ro="@read_only = 1", name="sp_set_session_context"):
    return f"EXEC {name} @key = N'{key}', @value = N'v', {ro};\nGO\n"


def _has(tmp_path, text, rid, **others):
    return rid in ids(tmp_path, text, **others)


def _alone(tmp_path, rid, text, others):
    """x.sql scanned with the one rule `rid` (so its own confidence shows, not a folded one), with the
    project facts of x.sql and the other files."""
    paths = []
    for stem, t in {"x": text, **others}.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    out = engine.scan_files(paths, [rule_by_id(rid)], TSQL, tsql_rules.build_facts)
    return [h for h in out.hits if h.file.endswith("x.sql")]


# -- AUTHZ-004 and the project facts (the brief's named tests) ------------------------------------------
def test_session_context_key_set_read_only_by_name_suppresses(tmp_path):
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=_set("role"))


def test_session_context_key_set_read_only_by_position_suppresses(tmp_path):
    other = "EXEC sys.sp_set_session_context N'role', N'v', 1;\nGO\n"
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=other)


def test_other_call_without_read_only_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=_set("role"), b="EXEC sp_set_session_context N'role', N'v';\nGO\n")


def test_key_only_in_a_comment_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other="-- " + _set("role").replace("\n", " ") + "\nGO\n")


def test_key_with_other_case_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=_set("Role"))


def test_variable_key_in_another_call_keeps_the_hit(tmp_path):
    other = _set("role") + "EXEC sp_set_session_context @key = @k, @value = N'v', @read_only = 1;\nGO\n"
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=other)


def test_unreadable_file_keeps_the_hit(tmp_path):
    (tmp_path / "bad.sql").mkdir()                   # a directory with a .sql name: it cannot be read
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    q = tmp_path / "other.sql"
    q.write_text(_set("role"), encoding="utf-8")
    facts = tsql_rules.build_facts([p, q, tmp_path / "bad.sql"])
    assert facts.values["incomplete"] == {"1"}
    out = tsql_rules.scan_paths([p, q, tmp_path / "bad.sql"])
    assert any(h.rule.id == "TSQL-AUTHZ-004" for h in out.hits)


def test_readable_project_has_no_incomplete_value(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(_set("role"), encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert "incomplete" not in facts.values or not facts.values["incomplete"]
    assert facts.values["readonly_context_keys"] == {"role"}


# -- project facts: what readonly_context_keys holds ----------------------------------------------------
def _facts(tmp_path, **files):
    paths = []
    for stem, text in files.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    return tsql_rules.build_facts(paths)


@pytest.mark.parametrize("text,keys", [
    ("EXEC sys.sp_set_session_context @key = N'a', @value = 1, @read_only = 1;\n", {"a"}),
    ("EXEC sp_set_session_context @read_only = 1, @key = 'a', @value = 2;\n", {"a"}),
    ("EXEC [master].[sys].[sp_set_session_context] N'a', 1, 1;\n", {"a"}),
    ("EXEC @rc = sys.sp_set_session_context N'a', 1, 1;\n", {"a"}),
    ("sp_set_session_context N'a', 1, 1\n", {"a"}),
    ("EXEC srv.master.sys.sp_set_session_context N'a', 1, 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a''b', 1, 1;\n", {"a'b"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'b', 1, 1;\n", {"a", "b"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'b', 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 0;\n", set()),
    ("EXEC sp_set_session_context N'a', 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, @ro;\n", set()),
    ("EXEC sp_set_session_context @key = N'a', @value = 1, @read_only = @ro;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context @k, 1, 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'a', 2;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\n-- EXEC sp_set_session_context N'a', 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nPRINT 'sp_set_session_context';\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nGRANT EXECUTE ON sys.sp_set_session_context TO app;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context N''a'', 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context N''b'', 1, 1');\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context @k, 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_' + N'session_context N''a'', 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_executesql N'EXEC sp_set_session_context N''a'', 1, 1';\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nDECLARE @p SYSNAME = N'sys.sp_set_session_context';\nEXEC @p N'a', 1, 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nDECLARE @p SYSNAME = N'dbo.other';\nEXEC @p 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nCREATE PROC q @p SYSNAME AS EXEC @p 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_help sp_set_session_context;\n", set()),
    # a name in a comment of the text that is run is not a call, unless an unknown operand can end the comment
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'SELECT 1 /* sp_set_session_context N''a'', 1 */');\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'SELECT 1 /* sp_set_session_context ' + @x + N' */');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nSELECT 1 AS sp_set_session_context_count;\n", {"a"}),
])
def test_readonly_context_keys(tmp_path, text, keys):
    assert _facts(tmp_path, f=text).values["readonly_context_keys"] == keys


def test_name_built_with_char_removes_every_key(tmp_path):
    name = " + ".join(f"CHAR({ord(c)})" for c in "sp_set_session_context")
    text = "EXEC sp_set_session_context N'a', 1, 1;\nEXEC('EXEC ' + " + name + " + ' N''b'', 1, 1');\n"
    assert _facts(tmp_path, f=text).values["readonly_context_keys"] == set()


@pytest.mark.parametrize("text", [
    "EXEC sp_set_session_context N'a', 1, 1;\nPRINT 'open",                 # a string that never closes
    "EXEC sp_set_session_context N'a', 1, 1;\n/* open",                    # a comment that never closes
    "EXEC sp_set_session_context N'a', 1, 1;\nSELECT 1 " + "x" * 21000 + "\n",   # a line the scan does not read
])
def test_open_or_long_file_is_incomplete(tmp_path, text):
    facts = _facts(tmp_path, f=text)
    assert facts.values["incomplete"] == {"1"}


def test_incomplete_blocks_suppression_in_every_file(tmp_path):
    ro = _set("role")
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro)
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="SELECT 1 /* never closed")
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="PRINT 'never closed")
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="SELECT 1 " + "x" * 21000)


def test_bad_bytes_are_incomplete(tmp_path):
    p = tmp_path / "f.sql"
    p.write_bytes(b"EXEC sp_set_session_context N'a', 1, 1;\n-- caf\xe9 \xff\n")
    assert tsql_rules.build_facts([p]).values["incomplete"] == {"1"}


def test_facts_see_the_same_text_as_the_scan(tmp_path):
    p = tmp_path / "f.sql"
    p.write_text(_set("a"), encoding="utf-16")             # SSMS default: the scan decodes it
    assert tsql_rules.build_facts([p]).values["readonly_context_keys"] == {"a"}


def test_empty_project_has_no_keys():
    facts = tsql_rules.build_facts([])
    assert facts.values["readonly_context_keys"] == set()
    assert not facts.values.get("incomplete")


def test_suppression_is_per_call(tmp_path):
    text = "IF SESSION_CONTEXT(N'ro') = 1 AND SESSION_CONTEXT(N'rw') = 1 SELECT 1;\nGO\n"
    assert _has(tmp_path, text, "TSQL-AUTHZ-004", o=_set("ro"))
    text2 = "IF SESSION_CONTEXT(N'ro') = 1 AND SESSION_CONTEXT(N'ro2') = 1 SELECT 1;\nGO\n"
    assert not _has(tmp_path, text2, "TSQL-AUTHZ-004", o=_set("ro") + _set("ro2"))


def test_scan_reuses_the_views_of_the_facts(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert str(p) in facts.views
    first = tsql_rules.scan_paths([p]).hits
    again = [h for h in engine.scan_files([p], tsql_rules.RULES, TSQL, tsql_rules.build_facts).hits]
    assert [(h.rule.id, h.line_no, h.confidence) for h in first] == [(h.rule.id, h.line_no, h.confidence) for h in again]


# -- the forms (tsql_access_forms.py): each rule scanned alone, with its confidence ----------------------
@pytest.mark.parametrize("rid,text,fires,conf,others", FORMS)
def test_form(tmp_path, rid, text, fires, conf, others):
    got = [h for h in _alone(tmp_path, rid, text, others or {}) if h.rule.id == rid]
    assert bool(got) is fires
    if fires and conf is not None:
        assert got[0].confidence == conf, got[0].block_note


def _new_ids():
    return [r.id for r in tsql_rules.RULES if r.id.startswith(("TSQL-AUTHZ", "TSQL-CRED"))]


def test_forms_cover_every_rule():
    assert sum(1 for f in FORMS if f[2]) >= 200 and sum(1 for f in FORMS if not f[2]) >= 100
    for rid in _new_ids():
        assert any(f[0] == rid and f[2] for f in FORMS) and any(f[0] == rid and not f[2] for f in FORMS), rid


def test_new_rules_are_api_surface():
    from core.owasp_web import RULES as OWASP
    for rid in _new_ids():
        assert OWASP[rid][3] == "api_surface"


# -- errors are not hidden: an unreadable file is skipped as before, any other error is raised -------------
def _broken_dialect():
    import dataclasses

    def boom(lines, mask_strings):
        raise RuntimeError("masking failed")
    return dataclasses.replace(TSQL, mask=boom)


def test_scan_file_raises_an_error_in_masking(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text("SELECT 1;\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        engine.scan_file(p, tsql_rules.RULES, _broken_dialect(), engine.ProjectFacts())
    with pytest.raises(RuntimeError):
        engine.scan_files([p], tsql_rules.RULES, _broken_dialect())


def test_scan_file_skips_an_unreadable_file_as_before(tmp_path):
    d = tmp_path / "x.sql"
    d.mkdir()                                       # a directory: read_bytes fails
    assert engine.scan_file(d, tsql_rules.RULES, TSQL, engine.ProjectFacts()) == ([], False, False, False)


def test_build_facts_raises_an_error_in_masking(tmp_path, monkeypatch):
    p = tmp_path / "x.sql"
    p.write_text("SELECT 1;\n", encoding="utf-8")
    monkeypatch.setattr(tsql_rules, "TSQL", _broken_dialect())
    with pytest.raises(RuntimeError):
        tsql_rules.build_facts([p])


def test_build_facts_marks_an_unreadable_file_incomplete(tmp_path):
    d = tmp_path / "x.sql"
    d.mkdir()
    assert tsql_rules.build_facts([d]).values["incomplete"] == {"1"}


# -- the views that build_facts keeps for the scan ----------------------------------------------------------
def _random_files(tmp_path, n, seed):
    import random
    from tsql_cases import CASES
    rng = random.Random(seed)
    texts = [t for _r, t, _f in CASES] + [f[1] for f in FORMS]
    paths = []
    for i in range(n):
        parts = []
        for _ in range(rng.randint(1, 6)):
            t = rng.choice(texts)
            kind = rng.choice(["whole", "whole", "cut", "drop", "open"])
            ls = t.split("\n")
            if kind == "cut":
                t = "\n".join(ls[:rng.randint(1, len(ls))])
            elif kind == "drop" and len(ls) > 1:
                del ls[rng.randrange(len(ls))]
                t = "\n".join(ls)
            elif kind == "open":
                t += "\nPRINT 'never closed\n"
            parts.append(t)
        p = tmp_path / f"r{i:03d}.sql"
        p.write_text("\n".join(parts), encoding="utf-8")
        paths.append(p)
    return paths


def _dump(out):
    return ([(h.rule.id, Path(h.file).name, h.line_no, h.confidence, h.block_note, h.also_matched) for h in out.hits],
            sorted(out.degraded_files), sorted(out.unterminated_files), sorted(out.long_line_files))


def test_a_kept_view_scans_exactly_like_a_fresh_one(tmp_path, monkeypatch):
    paths = _random_files(tmp_path, 80, 31)
    paths.append(paths[0])                                   # listed twice: the second is loaded fresh
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 10 ** 9)

    def fresh(ps):
        facts = tsql_rules.build_facts(ps)
        facts.views.clear()
        return facts
    kept = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    loaded = engine.scan_files(paths, tsql_rules.RULES, TSQL, fresh)
    assert _dump(kept) == _dump(loaded) and kept.hits


def test_kept_views_are_bounded(tmp_path, monkeypatch):
    paths = _random_files(tmp_path, 30, 5)
    sizes = [len(p.read_text(encoding="utf-8")) for p in paths]
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 3000)
    facts = tsql_rules.build_facts(paths)
    total = sum(len(v[0].joined_cm) for v in facts.views.values())
    first = len(next(iter(facts.views.values()))[0].joined_cm)
    assert 0 < len(facts.views) < len(paths)
    assert total <= max(3000, first)
    # the files past the bound are loaded again by the scan, and nothing changes
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 10 ** 9)
    a = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 3000)
    b = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    assert _dump(a) == _dump(b) and sizes


def test_a_view_is_used_once(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert str(p) in facts.views
    first = engine.scan_file(p, tsql_rules.RULES, TSQL, facts)
    assert str(p) not in facts.views
    again = engine.scan_file(p, tsql_rules.RULES, TSQL, facts)       # loaded fresh
    key = lambda r: [(h.rule.id, h.line_no, h.confidence, h.block_note) for h in r[0]]
    assert key(first) == key(again) and first[1:] == again[1:]


def test_no_facts_means_no_views_and_the_old_scan(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    assert engine.ProjectFacts().views == {}
    out = engine.scan_files([p], tsql_rules.RULES, TSQL)
    assert any(h.rule.id == "TSQL-AUTHZ-004" for h in out.hits)
