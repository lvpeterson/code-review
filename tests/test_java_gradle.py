"""Tokenizer and scanner tests for checks/javaengine/gradle.py."""
from checks.javaengine import gradle
from checks.javaengine.gradle import scan_build, tokenize


def strs(text, kotlin=False):
    return [t for t in tokenize(text, kotlin).tokens if t.kind == "str"]


def kinds(text, kotlin=False):
    return [(t.kind, t.text) for t in tokenize(text, kotlin).tokens if t.kind != "nl"]


def test_every_string_form_is_one_token():
    t = strs("""a = 'single'; b = "double"; c = '''tri
ple'''; d = \"\"\"dq
x\"\"\"; e = /slashy/; f = $/dollar/slashy/$""")
    assert [(s.form, s.value) for s in t] == [
        ("single", "single"), ("double", "double"), ("triple-single", "tri\nple"),
        ("triple-double", "dq\nx"), ("slashy", "slashy"), ("dollar-slashy", "dollar/slashy")]
    assert not any(s.interp for s in t)


def test_single_quoted_strings_never_interpolate():
    (s,) = strs("'a$b${c}'")
    assert s.interp is False and s.value == "a$b${c}" and s.masked == "a$b${c}" and s.inner == []
    (t,) = strs("'''x$y'''")
    assert t.interp is False


def test_interpolation_is_recorded_and_masked():
    (s,) = strs('"g:a:$v"')
    assert s.interp and s.masked == "g:a:\x00" and s.snippets == ["$v"]
    (t,) = strs('"${g}:${a}:1"')
    assert t.masked == "\x00:\x00:1" and t.snippets == ["${g}", "${a}"]
    (u,) = strs('"a\\$b"')
    assert u.interp is False


def test_nested_interpolation_keeps_inner_strings_and_balances_braces():
    src = '"x${list.map { "y${z(' + "'}'" + ')}" }.join("}")}w" + ' + "'tail'"
    got = strs(src)
    assert [t.value for t in got][1:] == ["tail"]
    s = got[0]
    assert s.interp and s.masked == "x\x00w"
    inner = [t for t in s.inner if t.kind == "str"]
    assert [t.value for t in inner] == ['y${z(\'}\')}', '}']
    assert [t.value for t in inner[0].inner if t.kind == "str"] == ["}"]
    assert [t.value for t in strs('"x${a}" + \'tail\'')] == ["x${a}", "tail"]


def test_comments_inside_strings_and_strings_inside_comments():
    got = strs("a = '// not a comment'\nb = \"/* nor this */\"\n// 'commented:out:1'\n/* \"also:commented:1\" */\nc = 'real:one:1'")
    assert [s.value for s in got] == ["// not a comment", "/* nor this */", "real:one:1"]
    assert strs("x = 1 // it's fine\ny = 'ok'")[0].value == "ok"


def test_slashy_versus_division():
    assert strs("def x = a / b / c") == [] and strs("def x = a/b/c") == [] and strs("def x = 4 / 2") == []
    assert [s.value for s in strs("def x = /a:b:1/")] == ["a:b:1"]
    assert [s.value for s in strs("foo(/a:b:1/, 2)")] == ["a:b:1"]
    assert [s.value for s in strs("def x = [/one/, /two/]")] == ["one", "two"]
    assert strs("def v = (a + b) / 2 / c") == [] and strs("def v = xs[0] / 2") == []
    s = strs("def x = /a${b}c/")[0]
    assert s.form == "slashy" and s.interp
    assert strs("x = /unterminated\ny = 'z'")[0].value == "z"      # no closing slash on the line: an operator


def test_kotlin_raw_strings_have_no_escapes():
    (s,) = strs('val x = """a\\"""', kotlin=True)
    assert s.value == "a\\" and s.form == "triple-double"
    (t,) = strs('val x = """a${b}c"""', kotlin=True)
    assert t.interp and t.masked == "a\x00c"
    assert strs("val c = '/'", kotlin=True)[0].value == "/"
    assert [s.value for s in strs('val x = a / b / "q"', kotlin=True)] == ["q"]


def test_brackets_are_matched_and_unterminated_input_is_unbalanced():
    assert tokenize("a(b[c]{d})").balanced
    for bad in ("foo(", "{", "a)", "(]", "'abc", '"abc ${', '"x${y', "/* open", "'''never", 'x = "a\nb"'):
        assert tokenize(bad).balanced is False, bad
    assert tokenize("").tokens == [] and tokenize("").balanced


def test_identifiers_numbers_operators_and_positions():
    toks = tokenize("a?.b ?: c -> 12.5 `war`").tokens
    assert [(t.kind, t.text) for t in toks] == [
        ("id", "a"), ("op", "?."), ("id", "b"), ("op", "?:"), ("id", "c"), ("op", "->"), ("num", "12.5"),
        ("id", "`war`")]
    assert toks[-1].name == "war"
    text = "x = 'ab'\n"
    (s,) = strs(text)
    assert text[s.pos:s.end] == "'ab'"


def test_never_raises_on_odd_input():
    for text in ["$/", "$", "\\", "`", "'\\", '"${', '"$', "}}}", "((((", "$/a", "/", "//", "/*", "\u0000", "a`b"]:
        for kt in (False, True):
            scan_build(text, kt)
            gradle.scan_settings(text, kt)


def test_statements_continue_over_operators_and_open_brackets():
    s = scan_build("dependencies {\n implementation(\n 'g:a:1',\n 'g:b:1'\n )\n implementation 'g:c:1' +\n '-x'\n"
                   " implementation 'g:d:1'\n   ?: 'g:e:1'\n implementation 'g:f:1'\n}")
    by = {c.dep[1]: c.certain for c in s.claims if c.kind == "dep"}
    assert by == {"a": True, "b": True, "c": False, "d": False, "e": False, "f": True}


def test_control_headers_take_their_body_from_a_later_line():
    s = scan_build("dependencies {\n if (a)\n\n implementation 'g:x:1'\n else if (b)\n implementation 'g:y:1'\n"
                   " else\n {\n implementation 'g:z:1'\n }\n implementation 'g:ok:1'\n}")
    assert {c.dep[1]: c.certain for c in s.claims} == {"x": False, "y": False, "z": False, "ok": True}


def test_scan_accounts_for_nested_interpolation_strings():
    s = scan_build('dependencies {\n implementation "g:a:${v("h:i:1")}"\n}\n')
    assert [(c.dep[:2], c.certain) for c in s.claims if c.kind == "dep"] == [(("h", "i"), False), (("g", "a"), True)]
    assert s.duplicates == 0 and sorted(s.ledger.values()) == ["certain", "uncertain"] and s.nonlit == []
