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


# -- fix round 5 ---------------------------------------------------------------------------------------------

import json
import os
import random
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def test_a_leading_bom_is_dropped_and_positions_follow_the_stripped_text():
    t = tokenize("﻿a = 'x'")
    assert t.tokens[0].pos == 0 and t.tokens[0].text == "a"
    (s,) = strs("﻿a = 'x'")
    assert "﻿a = 'x'"[1:][s.pos:s.end] == "'x'"
    assert scan_build("﻿dependencies { implementation 'g:a:1' }").claims[0].certain


def test_matching_brackets_are_paired_by_the_lexer():
    toks = tokenize("a(b[c], d)").tokens
    opens = [t for t in toks if t.kind == "open"]
    assert [(o.text, o.mate.text) for o in opens] == [("(", ")"), ("[", "]")]
    seqs = [t.seq for t in toks]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    assert tokenize("a(b").tokens[1].mate is None


def test_deep_nesting_is_unbalanced_not_an_error():
    for text in ("{" * 500 + "}" * 500, "if (x) {\n" * 300, '"' + "${" * 600, "foo(" * 5000, "[" * 5000):
        assert tokenize(text).balanced is False and tokenize(text).deep is True
        s = scan_build(text + "\n'g:deep:1'")
        assert not s.balanced and any("nesting is deeper" in i for i in s.issues)
        assert any(c.dep and c.dep[1] == "deep" for c in s.claims), text[:20]
        gradle.scan_settings(text)
    assert tokenize("{" * 60 + "}" * 60).deep is False


def test_import_and_package_lines_end_at_their_newline_and_postfix_operators_do_not_continue():
    s = scan_build("import a.b.*\ndependencies { implementation 'g:a:1' }\nimport c.D\npackage e\n")
    assert s.claims[0].certain
    s = scan_build('val x = y!!\ndependencies { implementation("g:a:1") }\nval z: String?\n', True)
    assert s.claims[0].certain
    s = scan_build("dependencies { implementation 'g:a:1' +\n '-x' }")
    assert not s.claims[0].certain       # a binary operator still continues


def test_slashy_candidates_do_not_rescan_the_line():
    t0 = tokenize("def x = a /b/ c")
    assert [s.value for s in t0.tokens if s.kind == "str"] == ["b"]
    assert [s.value for s in strs("x = a /b\\/c/ d")] == ["b\\/c"]
    assert strs("x = a //b") == [] and strs("x = a / b") == []


def test_a_slashy_string_hiding_a_quoted_coordinate_is_accounted_for():
    s = scan_build("def v = a /x 'g:sec:1' y/ b")
    assert [(c.dep, c.certain) for c in s.claims] == [(("g", "sec", "1"), False)]
    s = scan_build("def v = $/x \"g:sec:1\" y/$")
    assert [(c.dep, c.certain) for c in s.claims] == [(("g", "sec", "1"), False)]
    assert s.duplicates == 0


def test_an_unterminated_string_still_accounts_for_the_text_after_it():
    s = scan_build("x = ' foo 'g:sec:1' bar\ndependencies { implementation 'g:ok:1' }\n")
    assert {c.dep[1] for c in s.claims} == {"sec", "ok"} and not s.balanced
    assert not any(c.certain for c in s.claims)
    s = scan_build('x = """ never closed\ndependencies { implementation \'g:sec:1\' }')
    assert [c.dep[1] for c in s.claims] == ["sec"]
    s = scan_build("/* never closed\ndependencies { implementation 'g:sec:1' }")
    assert [c.dep[1] for c in s.claims] == ["sec"]


def test_exclusion_table_rows_are_unique_and_described():
    names = [r.name for r in gradle.EXCLUSIONS]
    assert len(set(names)) == len(names) >= 14
    assert all(r.kind in ("block", "call", "assignment", "configuration", "reference") for r in gradle.EXCLUSIONS)


_ROW_INPUTS = {
    "plugins": "plugins { id 'a:b:1' }",
    "buildscript": "buildscript { dependencies { classpath 'a:b:1' } }",
    "constraints": "dependencies { constraints { api 'a:b:1' } }",
    "components": "dependencies { components { x('a:b:1') } }",
    "modules": "dependencies { modules { y('a:b:1') } }",
    "force statement": "configurations.all { resolutionStrategy.force 'a:b:1' }",
    "forcedModules statement": "configurations.all { resolutionStrategy { forcedModules = ['a:b:1'] } }",
    "substitute statement": ("configurations.all { resolutionStrategy { dependencySubstitution { "
                             "substitute module('a:b') using module('a:c:1') } } }"),
    "exclude statement": "dependencies { implementation('x:y:1') { exclude group: 'a', name: 'b' } }",
    "test configuration": "dependencies { testImplementation 'a:b:1' }",
    "block head": "project(':p') { }",
    "receiver": "project(':p').projectDir = file('x')",
    "task ordering": "task t { dependsOn project(':p') }",
    "evaluationDependsOn": "evaluationDependsOn(project(':p').path)",
}


def test_every_exclusion_row_has_a_positive_input_and_shows_up_in_the_ledger():
    assert set(_ROW_INPUTS) == {r.name for r in gradle.EXCLUSIONS}
    for name, text in _ROW_INPUTS.items():
        reasons = {v.split(":", 1)[1] for v in scan_build(text).ledger.values() if v.startswith("excluded:")}
        assert name in reasons, (name, reasons)


def test_exclusion_reasons_in_the_ledger_are_table_names():
    names = {r.name for r in gradle.EXCLUSIONS}
    text = ("plugins { id 'a:b:1' }\nbuildscript { dependencies { classpath 'a:c:1' } }\n"
            "dependencies { testImplementation 'a:d:1'\n constraints { api 'a:e:1' }\n components { x('a:f:1') }\n"
            " modules { y('a:g:1') } }\nconfigurations.all { resolutionStrategy.force 'a:h:1'\n exclude group: 'a', name: 'i'\n"
            " resolutionStrategy.forcedModules = ['a:j:1']\n resolutionStrategy.dependencySubstitution { substitute module('a:k:1') } }\n"
            "task t { dependsOn project(':p')\n evaluationDependsOn(project(':q').path) }\nproject(':r') { }\n"
            "project(':s').projectDir = file('x')\n")
    s = scan_build(text)
    reasons = {v.split(":", 1)[1] for v in s.ledger.values() if v.startswith("excluded:")}
    assert reasons <= names and len(reasons) >= 12, reasons


def _run_child(code: str, *args: str, seed: str | None = None) -> str:
    env = dict(os.environ)
    if seed is not None:
        env["PYTHONHASHSEED"] = seed
    done = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, env=env,
                          cwd=str(_ROOT), timeout=30)
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout


_HASH_CHILD = """
import sys
sys.path.insert(0, sys.argv[1])
from checks.javaengine import gradle, project
text = open(sys.argv[2], encoding='utf-8').read()
print(repr(gradle.scan_build(text)))
print(repr(gradle.scan_settings(text)))
m = project.get_model(__import__('pathlib').Path(sys.argv[3]))
print(repr([(x.dir, x.dependencies, x.inherited_dependencies, x.uncertain_dependencies, x.project_deps,
             x.uncertain_project_deps, x.unresolved_project_deps, x.packaging, x.packaging_uncertain,
             x.build_unreadable, x.edge_exclusions, x.global_exclusions, x.optional_dependencies) for x in m.modules]))
print(repr(m.notes))
"""

_HASH_TEXT = """include 'a', 'b'
dependencies {
  implementation group: 'g', name: 'one', zeta: 1, alpha: 2, changing: 3, transitive: false, version: v, classifier: x
  implementation(libs.q, libs.b, libs.a, deps.z, deps.y)
  kapt deps.proc
  add('implementation', libs.m)
}
subprojects { dependencies { api 'g:two:1' } }
apply plugin: 'war'
apply foo: 1, bar: 2, baz: 3
project(':a') { dependencies { implementation 'g:three:1' } }
configurations.all { exclude group: 'g', module: 'm'
  exclude module: 'n' }
configurations.runtimeClasspath.exclude group: 'h'
allprojects { p -> p.dependencies { implementation(project('b')) { exclude group: 'x', module: 'y'
  transitive = false } } }
dependencies { implementation 'g:ext:1@jar'
  implementation(project(':b')) { exclude group: 'z' } }
configurations.all { resolutionStrategy.dependencySubstitution { substitute module('s:t') using project(':b') } }
configurations.all { resolutionStrategy.eachDependency { d -> d.useTarget 'u:v:1' } }
apply from: "$rootDir/gradle/missing.gradle"
"""


def test_the_scan_does_not_depend_on_the_hash_seed(tmp_path):
    from javaengine_util import write_tree
    text = tmp_path / "text.gradle"
    text.write_text(_HASH_TEXT, encoding="utf-8")
    root = tmp_path / "tree"
    pom_dep = ("<dependency><groupId>g</groupId><artifactId>{}</artifactId><optional>true</optional><exclusions>"
               "<exclusion><groupId>x</groupId><artifactId>y</artifactId></exclusion>"
               "<exclusion><groupId>*</groupId><artifactId>z</artifactId></exclusion></exclusions></dependency>")
    write_tree(root, {"settings.gradle": "include 'a', 'b'\nversionCatalogs { create('deps') { } }",
                      "build.gradle": _HASH_TEXT, "a/build.gradle": "", "b/build.gradle": "dependencies { api libs.zz }",
                      "m/pom.xml": "<project><artifactId>m</artifactId><dependencies>" + pom_dep.format("one") + pom_dep.format("two")
                                   + "</dependencies></project>"})
    outputs = [_run_child(_HASH_CHILD, str(_ROOT), str(text), str(root), seed=seed) for seed in ("1", "2", "31337")]
    assert outputs[0] == outputs[1] == outputs[2] and len(outputs[0]) > 500
    assert "edge_exclusions" not in outputs[0] and "Exclusion(" in outputs[0]      # the new facts are in what is compared
    assert "('g', 'one')" in outputs[0]


_PERF_CHILD = """
import json, sys, time
sys.path.insert(0, sys.argv[1])
from checks.javaengine import gradle
cases = {
    "100k name tokens": "dependencies { implementation(" + "name: " * 100000 + ") }",
    "50k nested project(": "dependencies { implementation(" + "project(" * 50000 + ") }",
    "50k project() in one statement": "x = " + "project(':a') + " * 50000 + "1",
    "1MB of ' /b '": "def x = 1" + " /b " * 250000,
    "1MB of ' /b ' on later lines": "def x = a\\n" + " /b " * 250000 + "\\n",
    "300k newlines after if": "if (x)" + "\\n" * 300000 + "foo 'g:a:1'",
}
out = {}
for name, text in cases.items():
    t0 = time.perf_counter()
    gradle.scan_build(text)
    out[name] = time.perf_counter() - t0
print(json.dumps(out))
"""


def test_pathological_inputs_finish_quickly():
    out = json.loads(_run_child(_PERF_CHILD, str(_ROOT)).strip().splitlines()[-1])
    assert len(out) == 6
    slow = {k: round(v, 2) for k, v in out.items() if v >= 5}
    assert slow == {}, slow


_POOL = [
    "dependencies {", "}", "{", "(", ")", "[", "]", "if (x) {", "else {", "subprojects {", "allprojects {",
    "buildscript {", "plugins {", "constraints {", "components {", "configurations.all {", "resolutionStrategy {",
    "project(':lib') {", "afterEvaluate {", "modules {", "tasks.register('t') {", "if (x)", "else", "for (i in l)",
    "implementation {L}", "testImplementation {L}", "classpath {L}", "api({L})", "compileOnly {L}", "add('implementation', {L})",
    "add('testImplementation', {L})", "exclude group: 'g', name: 'art{N}'", "force {L}", "resolutionStrategy.force {L}",
    "substitute module('a:b') using module('g:art{N}:1')", "apply from: 'x.gradle'", "apply plugin: 'war'",
    "apply { from 'y.gradle' }", "dependsOn project(':lib')", "project(':lib')", "projects.lib", "libs.x", "deps.y",
    "implementation platform({L})", "implementation group: 'g', name: 'art{N}', version: v", "def v = {L}",
    "// 'g:cmt{N}:1'", "/* 'g:cmt{N}:1' */", '"""', "'''", '"', "'", "/", "${", "$/", "/$", "\n", "\n", ";", "=", "+", "?:",
    "!!", "?", "\\", ",", ".", "->", "<", ">", "findProject(':lib')", "project(path: ':lib', configuration: 'x')",
    "[{L}, {L}]", "implementation(group = 'g', name = 'art{N}')", "def s = /g:art{N}:1/", "def s = a /x {L} y/ b",
    "plugins { id 'war' }", "pluginManager.apply('war')", "implementation {L} { exclude group: 'g', module: 'art{N}' }",
    "implementation(project(':lib')) { exclude group: 'g', module: 'art{N}' }", "configurations.all { exclude group: 'g', module: 'art{N}' }",
    "configurations.all { transitive = false }", "exclude module: x", "exclude(group = 'g', module = 'art{N}')",
    "project('lib')", "project('a:lib')", "implementation project('lib')", "implementation {L}@jar", "implementation(libs.x) { exclude group: 'g' }",
    "apply from: \"$rootDir/gradle/x.gradle\"", "apply from: rootProject.file('x.gradle')", "apply from: new File(projectDir, 'y.gradle')",
    "apply from: \"${rootDir}/z.gradle\"", "apply from: rootDir.resolve('w.gradle')", "apply from: file(\"$rootDir/v.gradle\")",
    "configurations.all { resolutionStrategy.dependencySubstitution { substitute module('a:art{N}') using project(':lib') } }",
    "configurations.all { resolutionStrategy.eachDependency { d -> d.useTarget 'g:art{N}:1' } }",
    "allprojects { p ->", "p.dependencies {", "subprojects { project -> dependencies {", "apply plugin: 'org.gradle.war'",
    "project(':lib').apply plugin: 'war'", "rootProject.apply(from: 'gradle/s.gradle')", "isTransitive = false", "setTransitive(false)",
    # round 1: block resolutionStrategy, interpolated exclude, per-module relative scripts, file filters, convention plugins
    "configurations.all { resolutionStrategy { eachDependency { d -> d.useTarget 'g:art{N}:1' } } }",
    "configurations.all { resolutionStrategy { dependencySubstitution { substitute module('g:art{N}') using project(':lib') } } }",
    "configurations { all { resolutionStrategy { dependencySubstitution { all { useTarget('g:art{N}:1') } } } } }",
    "def s{N} = \"${exclude(group: 'g', module: 'art{N}')}\"", "subprojects { apply from: 'gradle/x.gradle' }",
    "allprojects { apply from: file('y.gradle') }", "project(':lib') { apply from: \"$projectDir/z.gradle\" }",
    "def t = fileTree(dir: d, exclude: ['**/x/**'])", "jar { exclude 'a.txt' }", "bootJar { exclude('BOOT-INF/lib/x.jar') }",
    "plugins { id 'my-conv' }", "plugins { alias(libs.plugins.conv) }", "apply plugin: SomeClass",
    "dependencies { modules { module('g:art{N}') { replacedBy('x:y') } } }", "exclude('g', 'art{N}')",
    # round 2: single-string excludes, dependency-management plugin, withDependencies, packaged-jar filters, dotted modules
    "exclude 'g:art{N}'", "exclude('g:art{N}')", "configurations.all { exclude 'g:art{N}' }", "implementation {L} { exclude 'g:art{N}' }",
    "dependencyManagement { dependencies { dependency('x:y:{N}') { exclude 'g:art{N}' } } }",
    "dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry('y') { exclude 'g:art{N}' } } } }",
    "dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry 'y' { exclude 'g:art{N}' } } } }",
    "dependencies { components { withModule('g:a') { withDependencies { removeAll { true } } } } }",
    "bootJar { exclude 'BOOT-INF/lib/security-{N}.jar' }", "bootJar { exclude { it.name == 'security' } }", "val test = 1",
    "test.exclude('g', 'art{N}')", "dependencies.modules { module('g:art{N}') { replacedBy('x:y') } }", "apply plugin: someVar",
    "gradlePlugin { plugins { x { id = pluginId } } }", "tasks.jar.exclude('a.txt')",
]


def _fuzz_text(rng: random.Random):
    n = rng.randint(3, 16)
    parts = []
    counter = [0]

    def lit():
        counter[0] += 1
        k = counter[0] + rng.randint(0, 9) * 100
        form = rng.choice(["'g:art%d:1'", '"g:art%d:1"', "'g:art%d:1:tests'", '"g:art%d:${v}"', "'g:art%d'", "'''g:art%d:1'''"])
        return form % k

    for _ in range(n):
        frag = rng.choice(_POOL)
        while "{L}" in frag:
            frag = frag.replace("{L}", lit(), 1)
        if "{N}" in frag:
            counter[0] += 1
            frag = frag.replace("{N}", str(counter[0] + 5000))
        parts.append(frag)
        parts.append(rng.choice([" ", " ", "\n", "", " "]))
    return "".join(parts)


def _all_str_tokens(tokens):
    work = list(tokens)
    while work:
        t = work.pop()
        if t.kind == "str":
            yield t
            work.extend(t.inner)


def check_fuzz_text(text: str, kotlin: bool = False) -> list[str]:
    """Problems found scanning `text`: none expected."""
    problems = []
    try:
        s = scan_build(text, kotlin)
        gradle.scan_settings(text, kotlin)
        again = scan_build(text, kotlin)
    except BaseException as exc:      # noqa: BLE001 -- the point is that nothing raises
        return [f"raised {type(exc).__name__}: {exc}"]
    if s.duplicates:
        problems.append("a token was claimed twice")
    if s != again:
        problems.append("not deterministic")
    if not s.balanced and any(c.certain or c.placed for c in s.claims):
        problems.append("unbalanced text placed a claim as certain or owned")
    lexed = tokenize(text, kotlin)
    problems += exclusion_problems(text, s, lexed)
    toks = list(_all_str_tokens(lexed.tokens))
    for t in toks:
        kind = gradle._coord(t)[0]
        if kind in ("dep", "udep") and t.pos not in s.ledger:
            problems.append(f"coordinate token at {t.pos} not claimed: {t.text[:40]!r}")
    # every inserted literal outside a comment must be claimed, unless a closed quoted string swallowed its quote
    import re
    for m in re.finditer(r"""(?<!['"])('''|\"\"\"|'|")g:art\d+[^'"\n]*\1(?!['"])""", text):
        p = m.start()
        if not re.fullmatch(r"g:art\d+(?::[A-Za-z0-9_.\-]*){0,2}", m.group(0).strip("'\"")):
            continue                # a mutated text may no longer hold a coordinate
        if any(p + k in s.ledger for k in range(len(m.group(1)))) or (kotlin and m.group(1) == "'''"):
            continue                # claimed (a raw match is keyed at the innermost quote); Kotlin has no '''
        swallowed = any(t.pos < p < t.end and t.form in ("single", "double", "triple-single", "triple-double") and t.closed
                        for t in toks)
        commented = any(text.rfind(c, 0, p) > text.rfind("\n", 0, p) for c in ("//",)) or (
            text.rfind("/*", 0, p) > text.rfind("*/", 0, p))
        if not swallowed and not commented:
            problems.append(f"literal at {p} lost: {m.group(0)!r}")
    return problems


_FACT_WORDS = {"exclude", "transitive", "isTransitive", "setTransitive", "substitute", "useTarget", "withDependencies"}
# an exclude directly or indirectly inside one of these heads is not a dependency exclusion (or is read as one only in
# part): the oracle leaves that single match alone. Everything else is checked.
_SKIP_HEADS = ({"buildscript", "plugins", "constraints", "components", "modules", "classpath", "tasks", "task", "sourceSets",
                "fileTree", "from", "into"} | set(gradle._FILE_SPEC_HEADS))
_EXCL_STATS = {"texts": 0, "with_match": 0, "checked": 0, "skipped": 0}
_FORM_STATS: dict[str, list[int]] = {}      # form -> [checked matches, skipped matches]
_EXCL_RE = __import__("re").compile(
    r"exclude (?:group: '(g)', )?module: '(art\d+)'|exclude\(group = '(g)', module = '(art\d+)'\)"
    r"|exclude\s*\(?\s*['\"](g):(art\d+)['\"]\s*\)?")


def _heads_at(tokens, pos):
    """The first name of each statement whose `{` encloses the token at `pos` (top-level tokens only), or None."""
    stack, first = [], None
    for t in tokens:
        if t.pos == pos:
            return list(stack)
        if t.kind in ("nl", "semi"):
            first = None
        elif t.kind == "open" and t.text == "{":
            stack.append(first or "")
            first = None
        elif t.kind == "close" and t.text == "}":
            if stack:
                stack.pop()
            first = None
        elif t.kind == "id" and first is None:
            first = t.name
    return None


def exclusion_problems(text: str, s, lexed) -> list[str]:
    """Every `exclude` token is a fact: unbalanced text counts tokens, balanced text records each dependency
    exclude of the generated forms (map, Kotlin named, single string) with its group and artifact or a wildcard."""
    problems = []
    toks = []
    work = [lexed.tokens]
    while work:
        for t in work.pop():
            if t.kind == "str":
                work.extend([t.inner] if t.inner else [])
            elif t.kind == "id" and t.name in _FACT_WORDS:
                toks.append(t)
    _EXCL_STATS["texts"] += 1
    if not lexed.balanced:
        if len(s.excls) != len(toks):
            problems.append(f"{len(toks)} exclusion tokens but {len(s.excls)} entries")
        if any(c.certain or c.placed for c in s.excls):
            problems.append("an exclusion of unbalanced text is certain or placed")
        return problems
    positions = {t.pos for t in toks if t.name == "exclude"}
    facts = {c.gexcl[:2] for c in s.excls if c.gexcl} | {e[:2] for c in s.claims for e in c.excl + (c.shared or [])}
    matches = [m for m in _EXCL_RE.finditer(text) if m.start() in positions]      # not in a string or a comment
    if not matches:
        return problems
    _EXCL_STATS["with_match"] += 1
    assessed = False
    for m in matches:
        heads = _heads_at(lexed.tokens, m.start())
        form = ("single" if m.group(5) else "kotlin" if m.group(3) else "map") + ("-in-dependencyManagement" if heads and "dependencyManagement" in heads else "")
        stats = _FORM_STATS.setdefault(form, [0, 0])
        if heads is None or any(h in _SKIP_HEADS or gradle.is_test_config(h) for h in heads):
            stats[1] += 1
            continue
        stats[0] += 1
        assessed = True
        group = m.group(1) or m.group(3) or m.group(5)
        art = m.group(2) or m.group(4) or m.group(6)
        # recorded with its group and artifact, or as a wildcard that covers them
        if not any(f[0] in (None, group) and f[1] in (None, art) for f in facts):
            problems.append(f"exclusion of {group}:{art} lost")
    _EXCL_STATS["checked" if assessed else "skipped"] += 1
    return problems


def test_fuzz_nothing_raises_nothing_is_claimed_twice_and_every_literal_is_claimed():
    rng = random.Random(20261130)
    bad = []
    for _ in range(2000):
        text = _fuzz_text(rng)
        problems = check_fuzz_text(text, rng.random() < 0.3)
        if problems:
            bad.append((text, problems))
    assert bad[:3] == []
    # the oracle must have really looked: texts it had to skip are under half of all texts (and of those with a match)
    assert _EXCL_STATS["checked"] > 100, _EXCL_STATS
    for form in ("map", "kotlin", "single", "single-in-dependencyManagement"):
        assert _FORM_STATS.get(form, [0, 0])[0] >= 1, (form, _FORM_STATS)       # every form was really checked
    assert _EXCL_STATS["skipped"] < _EXCL_STATS["texts"] / 2 and _EXCL_STATS["skipped"] < _EXCL_STATS["with_match"] / 2, _EXCL_STATS


_BALANCED_POOL = [
    "dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'art{N}' } }",
    "dependencies { implementation('k:a{N}:1') { exclude(group: 'g', module: 'art{N}') } }",
    "configurations.all { exclude group: 'g', module: 'art{N}' }",
    "configurations { implementation { exclude group: 'g', module: 'art{N}' } }",
    "configurations.runtimeClasspath.exclude group: 'g', module: 'art{N}'",
    "subprojects { configurations.all { exclude group: 'g', module: 'art{N}' } }",
    "allprojects { p -> p.dependencies { implementation(project('lib')) { exclude group: 'g', module: 'art{N}' } } }",
    "project(':lib') { dependencies { implementation('k:b{N}:1') { exclude group: 'g', module: 'art{N}' } } }",
    "afterEvaluate { configurations.all { exclude group: 'g', module: 'art{N}' } }",
    "foo { exclude group: 'g', module: 'art{N}' }",
    "configurations.all { resolutionStrategy.dependencySubstitution { substitute module('g:art{N}') using project(':lib') } }",
    "dependencies { implementation 'k:c{N}:1@jar' }", "dependencies { api project('a:lib') }", "dependencies { api projects.lib }",
    "apply from: \"$rootDir/gradle/x.gradle\"", "apply from: new File(projectDir, 'y.gradle')", "apply plugin: 'org.gradle.war'",
    "project(':lib').apply plugin: 'war'", "plugins { id 'java' }", "buildscript { dependencies { classpath 'k:d{N}:1' } }",
    "// a comment", "def x = 1", "tasks.register('t') { dependsOn project(':lib') }",
    "configurations.all { resolutionStrategy { eachDependency { d -> d.useTarget 'k:e{N}:1' } } }",
    "subprojects { apply from: 'gradle/x.gradle' }", "def t = fileTree(dir: d, exclude: ['**/x/**'])", "jar { exclude 'a.txt' }",
    "dependencies { api(project(':lib')) { exclude group: 'g', module: 'art{N}' } }",
]


def test_fuzz_balanced_builds_record_every_plain_exclusion_and_never_raise():
    rng = random.Random(777)
    checked = 0
    for _ in range(600):
        parts = []
        for k in range(rng.randint(1, 6)):
            parts.append(rng.choice(_BALANCED_POOL).replace("{N}", str(rng.randint(1, 9999))))
        text = "\n".join(parts)
        s = scan_build(text)
        assert s.balanced and s.duplicates == 0, text
        lexed = tokenize(text)
        assert exclusion_problems(text, s, lexed) == [], text
        checked += 1
    assert checked == 600


def test_class_typed_configure_reads_literal_ids_and_flags_non_literal_ones():
    lit = '{ plugins { create("p") { id = "com.example.p" } } }'
    var = '{ plugins { create("p") { id = pid } } }'
    for head, kt in (("configure(GradlePluginDevelopmentExtension::class.java) ", True),
                     ("extensions.configure(GradlePluginDevelopmentExtension::class.java) ", True),
                     ("configure(GradlePluginDevelopmentExtension) ", False),
                     ("extensions.configure(GradlePluginDevelopmentExtension) ", False)):
        assert gradle.gradle_plugin_ids(head + lit, kt) == (["com.example.p"], False), head
        assert gradle.gradle_plugin_ids(head + var, kt) == ([], True), head


import pytest  # noqa: E402
from test_java_boot_default import gradle_app  # noqa: E402
_X = "exclude '**/spring-security*.jar'"
_DEPS = "def deps = configurations.runtimeClasspath.filter { !it.name.contains('security') }\n"


def check_unknown(tmp_path, case, extra=None):
    body, kotlin = case
    state, notes = gradle_app(tmp_path, body, kotlin, extra)
    assert state != "protected", (state, notes)


# -- custom-named packaging tasks -------------------------------------------------------------------------------------
_CUSTOM = {
    "register-named": ("tasks.register('fat', BootJar)\ntasks.named('fat') { %s }" % _X, False),
    "task-fat-dot": ("task fat(type: BootJar)\nfat.%s" % _X, False),
    "task-fat-block": ("task fat(type: BootJar) { mainClass = 'x.App' }\nfat { %s }" % _X, False),
    "task-jar-from": (_DEPS + "task fat(type: Jar)\nfat.from(deps)", False),
    "register-jar-named": ("def deps = slim()\ntasks.register('fat', Jar)\ntasks.named('fat') { from deps }", False),
    "variable-configure": ("def f = tasks.register('fat', BootJar)\nf.configure { %s }" % _X, False),
    "create-classpath": (_DEPS + "tasks.create('fat', BootJar).classpath = deps", False),
    "def-get": (_DEPS + "def f = tasks.register('fat', BootJar).get()\nf.classpath = deps", False),
    "tasks-dot": (_DEPS + "tasks.register('fat', BootJar)\ntasks.fat.classpath = deps", False),
    "get-by-name": (_DEPS + "tasks.register('fat', BootJar)\ntasks.getByName('fat').classpath = deps", False),
    "set-classpath": (_DEPS + "task fat(type: BootJar)\nfat.setClasspath(deps)", False),
    "shadow-custom": (_DEPS + "task fat(type: ShadowJar)\nfat.from(deps)\nfat.configurations = [deps]", False),
    "war-custom": (_DEPS + "task fat(type: War)\nfat.classpath = deps", False),
    "kotlin-registering": ('val fat by tasks.registering(BootJar::class)\nfat { exclude("**/spring-security*.jar") }', True),
    "kotlin-registering-get": ('val d = slim()\nval fat by tasks.registering(Jar::class)\nfat.get().from(d)', True),
    "kotlin-val-register": ('val d = slim()\nval fat = tasks.register<Jar>("fat")\nfat { from(d) }', True),
    "kotlin-named": ('tasks.register<BootJar>("fat")\ntasks.named<BootJar>("fat") { exclude("**/spring-security*.jar") }', True),
    "kotlin-named-untyped": ('tasks.register<BootJar>("fat")\n'
                             'tasks.named("fat") { (this as CopySpec).exclude("**/spring-security*.jar") }', True),
}


@pytest.mark.parametrize("key", _CUSTOM)
def test_a_custom_named_packaging_task_is_followed(tmp_path, key):
    check_unknown(tmp_path, _CUSTOM[key])


@pytest.mark.parametrize("parent,script", [
    ("apply from: 'p.gradle'", _DEPS + "task fat(type: BootJar)\nfat.classpath = deps\n"),
    ("task fat(type: BootJar)\napply from: 'p.gradle'", _DEPS + "fat.classpath = deps\n"),
    ("apply from: 'p.gradle'\n" + _DEPS + "fat.classpath = deps", "task fat(type: BootJar)\n"),
])
def test_a_custom_task_name_is_shared_with_applied_scripts(tmp_path, parent, script):
    check_unknown(tmp_path, (parent, False), {"p.gradle": script})


@pytest.mark.parametrize("body", [
    "task fat(type: BootJar) { mainClass = 'x.App' }",
    "task agent(type: Jar) { from sourceSets.main.output }\nassemble.dependsOn agent\n"
    "dependencies { implementation 'com.example:agent' }",
])
def test_an_unused_custom_packaging_task_changes_nothing(tmp_path, body):
    assert gradle_app(tmp_path, body) == ("protected", [])


# -- helpers called inside packaging values ---------------------------------------------------------------------------
_H = "def slim(t) { t.%s; '1' }\n" % _X
_HELPERS = {
    "def-local": (_H + "bootJar { def x = slim(it) }", False),
    "classpath": ("def filterSec(c) { c.filter { !it.name.contains('security') } }\n"
                  "bootJar { classpath = filterSec(classpath) }", False),
    "depends-on": (_H + "bootJar { dependsOn slim(it) }", False),
    "depends-on-this": (_H + "bootJar { dependsOn slim(this) }", False),
    "main-class": (_H + "bootJar { mainClass = slim(it) }", False),
    "version": (_H + "bootJar { archiveVersion = slim(it) }", False),
    "version-delegate": (_H + "bootJar { archiveVersion = slim(delegate) }", False),
    "manifest": (_H + "bootJar { manifest { attributes 'a': slim(it) } }", False),
    "interpolation": (_H + 'bootJar { archiveFileName = "a-${slim(it)}.jar" }', False),
    "enabled": (_H + "bootJar { enabled = slim(it) }", False),
    "weak-jar": (_H + "jar { archiveVersion = slim(it) }", False),
    "outside-block": (_H + "bootJar.archiveVersion = slim(bootJar)", False),
    "other-argument": ("def pick(x) { x }\nbootJar { archiveVersion = pick('1') }", False),
    "ext-closure": ("ext.slim = { it.classpath = files(); '1' }\nbootJar { archiveVersion = ext.slim(it) }", False),
    "ext-block": ("ext {\n slim = { it.classpath = files(); '1' }\n}\nbootJar { archiveVersion = slim(it) }", False),
    "closure-call": ("def slim = { it.classpath = files(); '1' }\nbootJar { archiveVersion = slim.call(it) }", False),
    "closure-passed": ("def slim = { classpath = files() }\nbootJar { dependsOn it.with(slim) }", False),
    "no-arg-mentions-task": ("def slim() { bootJar.classpath = files(); '1' }\njar { archiveVersion = slim() }", False),
    "kotlin": ('fun slim(t: Any): String { return "1" }\ntasks.bootJar { mainClass.set(slim(this)) }', True),
}


@pytest.mark.parametrize("key", _HELPERS)
def test_a_helper_that_may_receive_the_task_is_unknown(tmp_path, key):
    check_unknown(tmp_path, _HELPERS[key])


def test_a_helper_declared_in_the_parent_script_counts_in_an_applied_one(tmp_path):
    check_unknown(tmp_path, ("ext.slim = { it.classpath = files() }\napply from: 'p.gradle'", False),
                  {"p.gradle": "bootJar { archiveVersion = slim(it) }\n"})


def test_a_helper_without_arguments_changes_nothing(tmp_path):
    body = "def v() { '1' }\njar { archiveVersion = v() }\nbootJar { archiveVersion = v()\n archiveClassifier = \"${v()}\" }"
    assert gradle_app(tmp_path, body) == ("protected", [])


# -- rename and relocate ----------------------------------------------------------------------------------------------
_RENAMES = {
    "rename-regex": ("bootJar { rename '(.*)security(.*).jar', '$1.bin' }", False),
    "rename-name": ("bootJar { rename 'spring-security-web-(.*)', 'x-$1' }", False),
    "rename-starter": ("war { rename('spring-boot-starter-security', 'x') }", False),
    "rename-all": ('tasks.bootJar { rename("(.*)", "a-$1") }', True),
    "rename-closure": ("bootJar { rename { it.replace('security', 'x') } }", False),
    "rename-variable": ("def p = slim()\nbootJar { rename p, 'x' }", False),
    "rename-member": ("bootJar.rename '(.*).jar', '$1.bin'", False),
    "rename-jar-block": ("jar { from(configurations.runtimeClasspath.collect { zipTree(it) })\n"
                         " rename '(.*)security(.*)', 'x' }", False),
    "relocate": ("shadowJar { relocate 'org.springframework.security', 'x.sec' }", False),
    "relocate-parent": ("shadowJar { relocate 'org.springframework', 'x.s' }", False),
    "relocate-child": ("shadowJar { relocate('org.springframework.security.web', 'x.s') }", False),
    "relocate-slashes": ("shadowJar { relocate 'org/springframework/security', 'x/s' }", False),
    "relocate-variable": ("def p = slim()\nshadowJar { relocate p, 'x' }", False),
}


@pytest.mark.parametrize("key", _RENAMES)
def test_a_rename_or_relocate_of_security_is_unknown(tmp_path, key):
    check_unknown(tmp_path, _RENAMES[key])


@pytest.mark.parametrize("body", [
    "shadowJar { relocate 'com.google', 'x.google'\n relocate('org.springframework.boot.loader', 'x.l') }",
    "bootJar { rename 'application-prod.properties', 'application.properties' }",
])
def test_an_unrelated_rename_or_relocate_changes_nothing(tmp_path, body):
    assert gradle_app(tmp_path, body) == ("protected", [])


# -- computed task names ----------------------------------------------------------------------------------------------
_COMPUTED = {
    "concat": (_DEPS + "tasks.getByName('boot' + 'Jar').classpath = deps", False),
    "index": (_DEPS + 'def p = \'boot\'\ntasks["${p}Jar"].classpath = deps', False),
    "named-block": ("def p = slim()\ntasks.named(p) { %s }" % _X, False),
    "find": (_DEPS + "def p = slim()\ntasks.findByName(p)?.classpath = deps", False),
    "get-at": (_DEPS + "def p = slim()\ntasks.getAt(p).classpath = deps", False),
    "stored": (_DEPS + "def p = slim()\ndef t = tasks.getByName(p)\nt.classpath = deps", False),
    "property": (_DEPS + 'def p = \'boot\'\ntasks."${p}Jar".classpath = deps', False),
    "inside-tasks": ("def p = slim()\ntasks { named(p) { %s } }" % _X, False),
    "cast": (_DEPS + "def p = slim()\n(tasks.getByName(p) as BootJar).classpath = deps", False),
}


@pytest.mark.parametrize("key", _COMPUTED)
def test_a_computed_task_name_that_is_configured_is_unknown(tmp_path, key):
    check_unknown(tmp_path, _COMPUTED[key])


@pytest.mark.parametrize("body", [
    "def p = 'test'\ntasks.build { dependsOn tasks.named(p) }",
    "def p = slim()\nif (tasks.findByName(p)) { println 'x' }",
    "def p = 'test'\ntasks.named(p, Test) { useJUnitPlatform() }",
    "tasks.named('test') { useJUnitPlatform() }",
])
def test_a_computed_task_name_that_is_only_used_changes_nothing(tmp_path, body):
    assert gradle_app(tmp_path, body) == ("protected", [])


# -- Kotlin `by tasks.getting` ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    'val jar by tasks.getting(Jar::class) { manifest { attributes("a" to "b") } }',
    'val jar by tasks.getting(Jar::class) { enabled = false }',
    'val bootJar by tasks.getting(BootJar::class) { mainClass.set("x.App") }\nbootJar.enabled = false',
])
def test_a_getting_delegate_with_the_tasks_own_name_is_read(tmp_path, body):
    assert gradle_app(tmp_path, body, True) == ("protected", [])


@pytest.mark.parametrize("body", [
    'val j by tasks.getting(Jar::class) { enabled = false }',
    'val jar by tasks.getting(BootJar::class) { enabled = false }',
    'val bootJar by tasks.getting(BootJar::class) { exclude("**/spring-security*.jar") }',
    'val bootJar by tasks.getting(BootJar::class) { }\nbootJar.exclude("**/spring-security*.jar")',
    'val d = slim()\nval jar by tasks.getting(Jar::class) { from(d) }',
])
def test_a_getting_delegate_that_may_drop_content_is_unknown(tmp_path, body):
    check_unknown(tmp_path, (body, True))


# -- a different artifact ---------------------------------------------------------------------------------------------
_ZIPS = {
    "extension": (_DEPS + "bootJar { enabled = false }\ntask fat(type: Zip) { from deps\n archiveExtension = 'jar' }", False),
    "extension-later": (_DEPS + "task fat(type: Zip) { from deps }\nfat.archiveExtension = 'war'", False),
    "repack": ("tasks.register('strip', Zip) { from zipTree(bootJar.archiveFile.get()) }", False),
    "tar": ("task fat(type: Tar) { from zipTree(jar.archiveFile) }", False),
    "kotlin": ('tasks.register<Zip>("fat") { archiveExtension.set("jar") }', True),
}


@pytest.mark.parametrize("key", _ZIPS)
def test_a_zip_that_makes_another_jar_is_unknown(tmp_path, key):
    check_unknown(tmp_path, _ZIPS[key])


def test_a_distribution_zip_changes_nothing(tmp_path):
    body = "tasks.register('dist', Zip) { from(tasks.jar)\n from(bootJar.archiveFile) }"
    assert gradle_app(tmp_path, body) == ("protected", [])
