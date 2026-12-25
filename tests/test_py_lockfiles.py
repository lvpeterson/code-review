"""pyproject.toml, Pipfile and lockfile readers, and the TOML loader.

Committed fixtures hold safe, current pins; anything unpinned or vulnerable is written into tmp_path.
"""
import ast
import sys
import time
from pathlib import Path

import pytest

from checks.py import manifests, toml_min
from checks.py.manifests import read_inventory
from checks.py.project import PyProject
from tests.pyfix import make_tree

FIXTURES = Path(__file__).parent / "fixtures" / "python"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def fixture(name):
    return read_inventory(PyProject(FIXTURES / name))


def inv(root, files):
    make_tree(root, files)
    return read_inventory(PyProject(root))


def reqs(i, file):
    return sorted((r.name, r.spec, r.group, r.line) for r in i.requirements if r.file == file)


def locks(i, file):
    return sorted((x.name, x.version, x.group, x.line) for x in i.locked if x.file == file)


def test_requirements_fixtures():
    hashed, plain = fixture("deps_requirements_hashed"), fixture("deps_requirements_unhashed")
    assert [(r.name, r.spec, r.hashes, r.line) for r in hashed.requirements] == [
        ("django", "==5.2.9", True, 1), ("requests", "==2.32.5", True, 3)]
    assert [(r.name, r.spec, r.hashes, r.line) for r in plain.requirements] == [
        ("django", "==5.2.9", False, 1), ("requests", "==2.32.5", False, 2)]
    assert not hashed.unread and not plain.unread


def test_pyproject_pep621():
    i = fixture("deps_pyproject")
    assert reqs(i, "pep621/pyproject.toml") == [
        ("django", "==5.2.9", "main", 9), ("gunicorn", "==23.0.0", "optional", 14),
        ("pytest", "==9.0.1", "dev", 15), ("requests", "==2.32.5", "main", 10),
        ("setuptools", "==80.9.0", "build", 2)]
    assert [r.marker for r in i.requirements if r.name == "requests"] == ["python_version >= '3.12'"]
    assert [(p.source, p.spec, p.file, p.line) for p in i.runtimes] == [
        ("requires-python", ">=3.12", "pep621/pyproject.toml", 7)]
    assert not i.unread, i.unread
    assert i.manifests == ["hatch/pyproject.toml", "pdm/pyproject.toml", "pep621/pyproject.toml"]
    assert i.lockfiles == ["pdm/pdm.lock"]


def test_pdm_and_hatch():
    i = fixture("deps_pyproject")
    assert reqs(i, "pdm/pyproject.toml") == [
        ("flask", "==3.1.2", "main", 4), ("pdm-backend", "==2.4.6", "build", 14), ("pytest", "==9.0.1", "dev", 7)]
    assert reqs(i, "hatch/pyproject.toml") == [
        ("fastapi", "==0.124.0", "main", 8), ("hatchling", "==1.28.0", "build", 2), ("pytest", "==9.0.1", "dev", 11),
        ("ruff", "==0.14.6", "dev", 14)]
    assert [(x.kind, x.url, x.file) for x in i.indexes] == [
        ("source", "https://packages.example.com/simple", "pdm/pyproject.toml")]


def test_pdm_lock():
    i = fixture("deps_pyproject")
    assert locks(i, "pdm/pdm.lock") == [
        ("flask", "3.1.2", "main", 9), ("pytest", "9.0.1", "dev", 18), ("sample-lib", "1.0.0", "main", 23)]
    assert [(x.name, x.vcs, x.ref, x.hashes) for x in i.locked] == [
        ("flask", "", "", True), ("pytest", "", "", False), ("sample-lib", "git", COMMIT, False)]


def test_poetry_fixture():
    i = fixture("deps_poetry")
    assert reqs(i, "pyproject.toml") == [
        ("django", ">=5.2.9,<6", "main", 8), ("gunicorn", ">=23.0,<24", "optional", 11),
        ("jinja2", "==3.1.6", "main", 10), ("poetry-core", "==2.2.1", "build", 22),
        ("pytest", ">=9.0,<10", "dev", 14), ("requests", ">=2.32.5,<2.33", "main", 9)]
    assert [(p.source, p.spec, p.line) for p in i.runtimes] == [("requires-python", ">=3.12,<4", 7)]
    assert [(x.kind, x.url, x.explicit) for x in i.indexes] == [
        ("source", "https://packages.example.com/simple", True)]
    assert not i.unread, i.unread


def test_poetry_lock():
    i = fixture("deps_poetry")
    assert locks(i, "poetry.lock") == [
        ("django", "5.2.9", "main", 4), ("gunicorn", "23.0.0", "optional", 27), ("pytest", "9.0.1", "dev", 18),
        ("sample-lib", "1.0.0", "main", 36)]
    assert [(x.name, x.vcs, x.ref, x.hashes) for x in i.locked] == [
        ("django", "", "", True), ("pytest", "", "", False), ("gunicorn", "", "", False),
        ("sample-lib", "git", COMMIT, False)]
    assert i.lockfiles == ["poetry.lock"]


def test_uv_lock():
    i = fixture("deps_uv")
    assert locks(i, "uv.lock") == [("django", "5.2.9", "main", 6), ("sample-lib", "1.0.0", "main", 15)]
    assert [(x.name, x.vcs, x.ref, x.hashes) for x in i.locked] == [
        ("django", "", "", True), ("sample-lib", "git", COMMIT, False)]
    assert reqs(i, "pyproject.toml") == [
        ("django", "==5.2.9", "main", 5), ("pytest", "==9.0.1", "dev", 9), ("requests", "==2.32.5", "main", 5),
        ("ruff", "==0.14.6", "dev", 8)]
    assert [(x.kind, x.url, x.explicit) for x in i.indexes] == [
        ("source", "https://packages.example.com/simple", True)]
    assert not i.unread, i.unread


def test_pipfile():
    i = fixture("deps_pipfile")
    assert reqs(i, "Pipfile") == [
        ("django", "==5.2.9", "main", 7), ("pytest", "==9.0.1", "dev", 12), ("requests", "==2.32.5", "main", 8)]
    assert [r.marker for r in i.requirements if r.name == "requests"] == ["python_version >= '3.12'"]
    assert ("pipfile", "3.12", "Pipfile", 15) in [(p.source, p.spec, p.file, p.line) for p in i.runtimes]
    assert not i.unread, i.unread


def test_pipfile_lock():
    i = fixture("deps_pipfile")
    assert locks(i, "Pipfile.lock") == [
        ("django", "5.2.9", "main", 9), ("pytest", "9.0.1", "dev", 20), ("sample-lib", "", "main", 14)]
    assert [(x.name, x.vcs, x.ref, x.hashes) for x in i.locked] == [
        ("django", "", "", True), ("sample-lib", "git", COMMIT, False), ("pytest", "", "", True)]
    assert ("pipfile", "3.12", "Pipfile.lock") in [(p.source, p.spec, p.file) for p in i.runtimes]
    assert i.lockfiles == ["Pipfile.lock"]


@pytest.mark.parametrize("constraint, spec", [
    ("^1.2", ">=1.2,<2"), ("^1.2.3", ">=1.2.3,<2"), ("^1", ">=1,<2"), ("^0.2.3", ">=0.2.3,<0.3"),
    ("^0.0.3", ">=0.0.3,<0.0.4"), ("^0.0", ">=0.0,<0.1"), ("^0", ">=0,<1"), ("^1.2.3a1", ">=1.2.3a1,<2"),
    ("~1.2", ">=1.2,<1.3"), ("~1.2.3", ">=1.2.3,<1.3"), ("~1", ">=1,<2"), ("~=1.4", "~=1.4"), ("1.2.3", "==1.2.3"),
    ("=1.2.3", "==1.2.3"), ("==1.2.3", "==1.2.3"), ("*", ""), ("1.*", "==1.*"), ("!=1.2.*", "!=1.2.*"),
    (">= 1.2, < 2", ">=1.2,<2"), (">=1.2 <2", ">=1.2,<2"), ("^1 || ^2", ">=1"), ("^2.7 | ^3.5", ">=2.7"),
    (">=1,<2 || >=3", ">=1"), (">1 || >=2", ">1"),
])
def test_poetry_constraints(tmp_path, constraint, spec):
    i = inv(tmp_path, {"pyproject.toml": f'[tool.poetry.dependencies]\ndemo = "{constraint}"\n'})
    assert [(r.name, r.spec, r.line) for r in i.requirements] == [("demo", spec, 2)] and not i.unread, i


@pytest.mark.parametrize("constraint", [
    "<1 || >=2", "* || ^2", "1.0 || 2.0", "^1 ||", "^abc", "^1.*", "1.2 - 2.0", "~=1", "1.x", "", "^1.0+local",
    ">=1," * 300,
])
def test_poetry_constraint_unread(tmp_path, constraint):
    i = inv(tmp_path, {"pyproject.toml": f'[tool.poetry.dependencies]\ndemo = "{constraint}"\n'})
    assert not i.requirements and [(u.file, u.line) for u in i.unread] == [("pyproject.toml", 2)], i


@pytest.mark.parametrize("entry, names", [
    ('{ path = "../lib" }', []), ('{ file = "x.whl" }', []), ('[{ version = "^1" }, { version = "^2" }]', []),
    ('{ git = "https://example.com/x.git", branch = "main" }', ["demo"]),
    ('{ url = "https://example.com/x.tar.gz" }', ["demo"]), ('{ version = 1 }', []), ('1', []),
    ('{ version = "^1", surprise = true }', ["demo"]),
])
def test_poetry_shapes_not_modelled_are_unread(tmp_path, entry, names):
    i = inv(tmp_path, {"pyproject.toml": f"[tool.poetry.dependencies]\ndemo = {entry}\n"})
    assert [r.name for r in i.requirements] == names and [u.line for u in i.unread] == [2], i


@pytest.mark.parametrize("text", [
    '[project]\ndynamic = ["dependencies"]\n',
    '[project]\ndependencies = "django"\n',
    '[project]\ndependencies = [1]\n',
    '[project]\ndependencies = [""]\n',
    '[project]\ndependencies = ["./local"]\n',
    '[project]\noptional-dependencies = ["x"]\n',
    'project = 1\n',
    '[dependency-groups]\ndev = [{ include-group = "missing" }]\n',
    '[tool.uv.sources]\ndemo = { git = "https://example.com/x.git" }\n',
    '[tool.pdm.resolution.overrides]\ndemo = "1.0"\n',
    '[tool.hatch.envs.a.overrides]\nmatrix.x.dependencies = [{ value = "demo" }]\n',
    '[tool.flit.metadata]\nrequires = ["demo"]\n',
    '[[tool.poetry.source]]\nname = "x"\n',
    '[tool.poetry]\ngroup = 1\n',
    '[tool.pixi.pypi-dependencies]\ndemo = "*"\n',
])
def test_pyproject_unread(tmp_path, text):
    i = inv(tmp_path, {"pyproject.toml": text})
    assert i.unread and all(u.file == "pyproject.toml" for u in i.unread) and not i.requirements, i


def test_uv_and_other_tool_lists_are_read(tmp_path):
    i = inv(tmp_path, {"pyproject.toml": (
        '[tool.uv]\ndev-dependencies = ["a==1"]\noverride-dependencies = ["b==1"]\n'
        'constraint-dependencies = ["c==1"]\nextra-index-url = ["http://i.example.com"]\n'
        '[tool.rye]\ndev-dependencies = ["d==1"]\n[tool.hatch.build.hooks.x]\ndependencies = ["e==1"]\n')})
    assert {(r.name, r.group) for r in i.requirements} == {
        ("a", "dev"), ("b", "main"), ("c", "constraint"), ("d", "dev"), ("e", "build")}
    assert [(x.kind, x.url) for x in i.indexes] == [("extra-index-url", "http://i.example.com")]
    assert not i.unread


def test_editable_dot_is_covered_by_pyproject(tmp_path):
    i = inv(tmp_path, {"requirements.txt": "-e .\n", "pyproject.toml": '[project]\ndependencies = ["django==1.0"]\n'})
    assert [(r.name, r.file) for r in i.requirements] == [("django", "pyproject.toml")] and not i.unread


def test_pipfile_shapes(tmp_path):
    i = inv(tmp_path, {"Pipfile": (
        '[packages]\na = "*"\nb = {git = "https://example.com/b.git", ref = "main"}\nc = {path = "./none"}\n'
        'd = 1\ne = {file = "https://example.com/e.tar.gz"}\n[docs]\nf = ">=1"\n')})
    assert {(r.name, r.spec, r.vcs, r.ref, r.group) for r in i.requirements} == {
        ("a", "", "", "", "main"), ("b", "", "git", "main", "main"), ("e", "", "", "", "main"),
        ("f", ">=1", "", "", "dev")}
    assert {u.line for u in i.unread} == {3, 4, 5, 6}


@pytest.mark.parametrize("name, text", [
    ("pyproject.toml", '[project]\ndependencies = ["django"'),
    ("poetry.lock", '[[package]]\nname = "x"\nversion = "1'),
    ("Pipfile", "[packages"),
    ("Pipfile.lock", "[]"),
    ("Pipfile.lock", "[" * 100_000 + "]" * 100_000),
    ("Pipfile.lock", '{"default": {}, "default": {}}'),
    ("Pipfile.lock", '{"default": {"x": {}}}'),
    ("Pipfile.lock", '{"default": {"x": {"version": ">=1"}}}'),
    ("Pipfile.lock", '{"default": {"x": {"file": "https://example.com/x.tar.gz"}}}'),
    ("poetry.lock", '[[package]]\nname = "x"\n'),
    ("uv.lock", 'version = 1\n[[package]]\nname = "x"\nsource = { registry = "https://pypi.org/simple" }\n'),
    ("pdm.lock", '[[package]]\nname = "x"\n'),
    ("poetry.lock", '[metadata]\nlock-version = "9.0"\n'),
    ("uv.lock", "version = 2\n"),
    ("pdm.lock", "[[distribution]]\nname = 'x'\n"),
    ("poetry.lock", "package = 1\n[metadata]\nlock-version = '2.0'\n"),
    ("pyproject.toml", "a = " + "[" * 100_000),
    ("pyproject.toml", "a." * 100_000 + "a = 1\n"),
])
def test_broken_files_are_unread(tmp_path, name, text):
    i = inv(tmp_path, {name: text})
    assert [u.file for u in i.unread] == [name] and not i.locked and not i.requirements, i


def test_local_entries_and_archives_in_locks(tmp_path):
    i = inv(tmp_path, {"uv.lock": (
        'version = 1\n[[package]]\nname = "a"\nsource = { directory = "libs/a" }\n'
        '[[package]]\nname = "b"\nversion = "2.0"\nsource = { path = "vendor/b-2.0-py3-none-any.whl" }\n')})
    assert [(x.name, x.version) for x in i.locked] == [("b", "2.0")] and not i.unread


def test_a_git_source_of_the_wrong_type_is_unread(tmp_path):
    i = inv(tmp_path, {"uv.lock": 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { git = ["#"] }\n'})
    assert [x.name for x in i.locked] == ["a"] and [u.line for u in i.unread] == [3]


def test_credentials_never_appear_in_why(tmp_path):
    secret = "https://bob:s3cret@example.com/x.git"
    i = inv(tmp_path, {
        "pyproject.toml": (f'[tool.poetry.dependencies]\na = {{ git = "{secret}" }}\nb = "s3cret"\n'
                           f'[project]\ndependencies = ["bob:s3cret@host"]\n'),
        "Pipfile": f'[packages]\nc = {{ git = "{secret}" }}\nd = {{ path = "s3cret/x" }}\n',
        "Pipfile.lock": '{"default": {"e": {"version": "s3cret"}}}'})
    assert len(i.unread) >= 5
    assert not any("s3cret" in u.why or "bob" in u.why for u in i.unread), i.unread


def test_paths_outside_the_root_are_not_opened(tmp_path, monkeypatch):
    seen = []
    real = Path.resolve
    monkeypatch.setattr(Path, "resolve", lambda self, *a, **k: (seen.append(str(self)), real(self, *a, **k))[1])
    i = inv(tmp_path, {"Pipfile": "[packages]\na = {path = '\\\\\\\\zzhost\\\\share'}\nb = {path = '../../zzfar'}\n"})
    assert len(i.unread) == 2 and not any("zzhost" in s or "zzfar" in s for s in seen)


@pytest.mark.parametrize("name, text", [
    ("uv.lock", "version = 1\n" + "".join(f'[[package]]\nname = "p{n}"\nversion = "1"\n' for n in range(20_000))),
    ("pyproject.toml", "[tool.poetry.dependencies]\n" + "".join(f'p{n} = "^1"\n' for n in range(40_000))),
    ("pyproject.toml", "[tool.poetry.dependencies]\na = '" + "^" * 500_000 + "'\n"),
    ("Pipfile.lock", '"' * 500_000 + "\\" * 500_000),
    ("pyproject.toml", '"""' * 100_000 + "\n" + "'" * 500_000),
])
def test_linear_time(tmp_path, name, text):
    start = time.perf_counter()
    inv(tmp_path, {name: text})
    assert time.perf_counter() - start < 20


# -- the loader ----------------------------------------------------------------------------------------------------
def fixture_toml():
    return sorted(p for p in FIXTURES.rglob("*") if p.suffix == ".toml" or p.name in ("Pipfile", "poetry.lock",
                                                                                     "uv.lock", "pdm.lock"))


@pytest.mark.parametrize("path", fixture_toml(), ids=lambda p: "/".join(p.parts[-2:]))
def test_fallback_matches_tomllib(path, monkeypatch):
    tomllib = pytest.importorskip("tomllib")
    text = path.read_text(encoding="utf-8")
    monkeypatch.setattr(toml_min, "_tomllib", None)
    assert toml_min.load(text) == tomllib.loads(text)


@pytest.mark.parametrize("text", [
    "a = 1979-05-27\n", "a = 07:32:00\n", "a = 1.5\n", "a = inf\n", 'a = "open\n', "a = '''open\n", "a = 012\n",
    "a = 1\na = 2\n", "[a]\n[a]\n", "a = {b = 1}\n[a]\n", "a = {b = 1}\na.c = 2\n", "a = []\n[[a]]\n",
    "[a.b]\n[a]\nb.c = 1\n", 'a = "\\x41"\n', 'a = "\\ud800"\n', "a = true x\n", "a = {b = 1,}\n", "a = 1\r",
    "[a]]\n",
])
def test_fallback_refuses(text, monkeypatch):
    monkeypatch.setattr(toml_min, "_tomllib", None)
    with pytest.raises(toml_min.TomlError):
        toml_min.load(text)


@pytest.mark.parametrize("text", [
    'a = """\n  x \\\n  y"""\nb = """q\\"""""\n', "a = '''\n'x'''''\n", 'a.b.c = 1\n[a.d]\n"e f".\'g\' = -1_000\n',
    "[[a]]\n[a.b]\nc = 1\n[[a]]\n[a.b]\nc = 2\n", "a = [ 0x1F, 0o7, 0b1, +0, [ {b.c = [1,\n2]} ], ] # c\n",
    'a = "\\u00e9\\U0001F600\\t"\r\nb = true\r\n',
])
def test_fallback_reads(text, monkeypatch):
    tomllib = pytest.importorskip("tomllib")
    monkeypatch.setattr(toml_min, "_tomllib", None)
    assert toml_min.load(text) == tomllib.loads(text)


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("text", ["a = " + "[" * 100_000, "a = " + "{b=" * 100_000, "[" + "a." * 100_000 + "a]\n",
                                  "a = " + "9" * 10_000])
def test_hostile_toml_raises_toml_error(text, fallback, monkeypatch):
    if fallback:
        monkeypatch.setattr(toml_min, "_tomllib", None)
    with pytest.raises(toml_min.TomlError):
        toml_min.load(text)


def test_stdlib_only():
    for module in (manifests, toml_min):
        for node in ast.walk(ast.parse(Path(module.__file__).read_text(encoding="utf-8"))):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module] if isinstance(node, ast.ImportFrom) else [])
            for name in names:
                assert name.partition(".")[0] in sys.stdlib_module_names | {"checks", "core", "tomllib"}, name
