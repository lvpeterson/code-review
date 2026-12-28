from checks.py.parse import parse_text, fallback_findings, unparsed_note

def test_valid_source_parses():
    pf = parse_text("x = 1\n", "a.py")
    assert pf.tree is not None and pf.error is None

def test_python2_print_classified():
    pf = parse_text('print "hi"\n', "legacy.py")
    assert pf.tree is None and pf.error == "python2"

def test_python2_except_comma_classified():
    # Python 3.14 accepts a bare "except A, e:" (PEP 758), so pair it with a
    # py2-only raise to force a parse failure that only the except rule classifies.
    pf = parse_text('try:\n    pass\nexcept Exception, e:\n    raise ValueError, "x"\n', "legacy.py")
    assert pf.tree is None and pf.error == "python2"

def test_broken_file_classified_syntax():
    assert parse_text("def f(:\n", "b.py").error == "syntax"

def test_newer_syntax_classified_when_unsupported(monkeypatch):
    import checks.py.parse as p
    monkeypatch.setattr(p, "_try_parse", lambda text, rel: None)  # simulate an interpreter that rejects it
    assert p.parse_text("type Point = tuple[int, int]\n", "n.py").error == "newer-syntax"

def test_fallback_flags_sinks_as_review():
    src = ('print "x"\n'
           'cursor.execute("SELECT * FROM t WHERE id = %s" % uid)\n'
           'data = pickle.loads(blob)\n'
           'subprocess.call(cmd, shell=True)\n'
           'yaml.load(f)\n'
           'requests.get(u, verify=False)\n'
           'DEBUG = True\n'
           'render_template_string(t)\n')
    ids = {(f.check_id, f.line) for f in fallback_findings(parse_text(src, "legacy.py"))}
    assert {("SQLI-001", 2), ("DESER-001", 3), ("CMD-001", 4), ("DESER-001", 5),
            ("PY-CRY-006", 6), ("CONFIG-001", 7), ("PY-SSTI-001", 8)} <= ids
    assert all(f.confidence == "REVIEW" for f in fallback_findings(parse_text(src, "legacy.py")))

def test_fallback_skips_safe_yaml_and_parsed_files():
    assert not fallback_findings(parse_text('print "x"\nyaml.load(f, Loader=yaml.SafeLoader)\n', "l.py"))
    assert fallback_findings(parse_text("cursor.execute('x' % y)\n", "ok.py")) == []

def test_unparsed_note_lists_files_and_reasons():
    files = [parse_text('print "a"\n', f"m{i}.py") for i in range(25)]
    note = unparsed_note(files)
    assert "25 Python file(s) could not be parsed" in note
    assert "m0.py (python2)" in note and "and 5 more" in note
    assert unparsed_note([parse_text("x=1\n", "a.py")]) is None
