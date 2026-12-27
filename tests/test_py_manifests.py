"""Manifest readers: requirements, setup files, runtime files.

Every vulnerable or unpinned manifest here is written into tmp_path at test time.
"""
import builtins
import io
import os
import time
from pathlib import Path

import pytest

from checks.py import manifests
from checks.py.manifests import canonical_name, read_inventory
from checks.py.project import PyProject
from tests.pyfix import make_tree


def inv(root, files=None):
    if files:
        make_tree(root, files)
    return read_inventory(PyProject(root))


def names(i):
    return sorted(r.name for r in i.requirements)


def unread_at(i):
    return {(u.file, u.line) for u in i.unread}


def test_canonical_name():
    assert canonical_name("Django_REST.framework") == "django-rest-framework"
    assert canonical_name("a__-..b") == "a-b"


@pytest.mark.parametrize("line, want", [
    ("Django==4.2.1", {"name": "django", "spec": "==4.2.1", "line": 1, "group": "main"}),
    ('requests[socks] >=2.0, <3 ; python_version>"3.8"',
     {"name": "requests", "spec": ">=2.0, <3", "marker": 'python_version>"3.8"'}),
    ("psycopg2_binary", {"name": "psycopg2-binary", "spec": ""}),
    ("django==4.2.1 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb",
     {"name": "django", "spec": "==4.2.1", "hashes": True, "line": 1}),
    ("git+https://example.com/x.git@main#egg=x", {"name": "x", "vcs": "git", "ref": "main"}),
    ("-e git+ssh://git@example.com/x.git@v1.0#egg=x&subdirectory=a", {"name": "x", "vcs": "git", "ref": "v1.0"}),
    ("pkg @ https://example.com/pkg.tar.gz", {"name": "pkg", "url": "https://example.com/pkg.tar.gz", "vcs": ""}),
    ('pkg @ https://example.com/pkg.tar.gz ; os_name == "nt"', {"name": "pkg", "marker": 'os_name == "nt"'}),
    ("django (>=1.0)", {"name": "django", "spec": ">=1.0"}),
    ("django==not.a.version", {"name": "django", "spec": "==not.a.version"}),
    ("django==1.0 # trailing", {"name": "django", "spec": "==1.0"}),
])
def test_requirements_table(tmp_path, line, want):
    i = inv(tmp_path, {"requirements.txt": line + "\n"})
    assert len(i.requirements) == 1, i
    got = i.requirements[0]
    assert {k: getattr(got, k) for k in want} == want
    assert got.file == "requirements.txt"
    assert not i.unread, i.unread
    assert i.manifests == ["requirements.txt"]


def test_index_options(tmp_path):
    i = inv(tmp_path, {"requirements.txt": (
        "--extra-index-url https://pypi.example.com/simple\n"
        "--trusted-host pypi.example.com\n"
        "-ihttp://a.example.com/s\n"
        "--index-url=https://b.example.com/s\n"
        "-f https://c.example.com/links\n"
        "--find-links=https://d.example.com/links\n"
        "--pre\n--prefer-binary\n--no-binary :all:\n--only-binary=:none:\n--use-pep517\n--require-hashes\n")})
    assert [(x.kind, x.url, x.line) for x in i.indexes] == [
        ("extra-index-url", "https://pypi.example.com/simple", 1), ("trusted-host", "pypi.example.com", 2),
        ("index-url", "http://a.example.com/s", 3), ("index-url", "https://b.example.com/s", 4),
        ("find-links", "https://c.example.com/links", 5), ("find-links", "https://d.example.com/links", 6)]
    assert not i.requirements and not i.unread, i.unread


@pytest.mark.parametrize("line", [
    "--frobnicate", "--requ base.txt", "django 1.0", "-i", "==1.0", "django==1.0 stray --frob",
    "--index-url https://x.example.com/s django==1.0", "./dist/pkg-1.0.tar.gz", "pkg-1.0-py3-none-any.whl",
    "-e ../sibling", "-e ./nowhere", "-r 'unclosed", "# -*- coding: utf-7 -*-", "-r https://example.com/r.txt",
])
def test_unreadable_lines_are_reported(tmp_path, line):
    i = inv(tmp_path, {"requirements.txt": line + "\nflask==1.0\n"})
    assert ("requirements.txt", 1) in unread_at(i), i
    assert "flask" in names(i)


def test_url_without_a_name_is_kept_and_reported(tmp_path):
    i = inv(tmp_path, {"requirements.txt": "git+https://example.com/x.git@main\n"})
    assert [(r.name, r.vcs, r.ref) for r in i.requirements] == [("", "git", "main")]
    assert unread_at(i) == {("requirements.txt", 1)}


def test_local_project_reference_is_covered_by_its_own_setup(tmp_path):
    i = inv(tmp_path, {"requirements/dev.txt": "-e .\n-e .[test]\n./libs/a\n",
                       "setup.py": "from setuptools import setup\nsetup(install_requires=['django==1.0'])\n",
                       "libs/a/setup.py": "from setuptools import setup\nsetup()\n"})
    assert not i.unread, i.unread
    assert names(i) == ["django"]


def test_env_var_is_unread_and_requirement_kept(tmp_path):
    i = inv(tmp_path, {"requirements.txt": ("django==${V}\n--index-url https://${U}:${P}@h.example.com/s\n"
                                            "git+https://${TOKEN}@example.com/x.git@main#egg=x\n${PKG}==1\n")})
    assert unread_at(i) == {("requirements.txt", n) for n in (1, 2, 3, 4)}
    assert names(i) == ["django", "x"]
    assert [x.kind for x in i.indexes] == ["index-url"]


def test_credentials_never_appear_in_why(tmp_path):
    i = inv(tmp_path, {"requirements.txt": (
        "-r https://bob:s3cret@example.com/r.txt\n-c https://bob:s3cret@example.com/c.txt\n"
        "git+https://bob:s3cret@example.com/x.git\n--bogus=https://bob:s3cret@example.com\n"
        "https://bob:s3cret@[bad/x\n-e bob:s3cret@host/path\nbob:s3cret@host\n")})
    assert len(i.unread) >= 6
    assert not any("s3cret" in u.why or "bob" in u.why for u in i.unread), i.unread


@pytest.mark.parametrize("data", [
    "\ufeffdjango==1.0\r\n".encode("utf-16-le"), "\ufeffdjango==1.0\r\n".encode("utf-16-be"),
    "django==1.0\r\n".encode("utf-8-sig"),
])
def test_utf16_and_bom_requirements_are_read(tmp_path, data):
    (tmp_path / "requirements.txt").write_bytes(data)
    i = inv(tmp_path)
    assert names(i) == ["django"] and not i.unread


@pytest.mark.parametrize("data", [
    "django==1.0\r\n".encode("utf-16-le"), "django==1.0\r\n".encode("utf-16-be"),
    "\ufeffdjango==1.0".encode("utf-32-le"),
])
def test_bomless_utf16_is_unread_not_empty(tmp_path, data):
    (tmp_path / "requirements.txt").write_bytes(data)
    i = inv(tmp_path)
    assert unread_at(i) == {("requirements.txt", 1)}
    assert i.manifests == ["requirements.txt"]


def test_includes(tmp_path):
    root = tmp_path / "root"
    (tmp_path / "outside.txt").write_text("leaked==1.0\n", encoding="utf-8")
    i = inv(root, {
        "requirements.txt": ("-r base.txt\n-r missing.txt\n-r ../outside.txt\n-r ${DIR}/x.txt\n"
                             f"-r {(tmp_path / 'outside.txt').as_posix()}\n-r sub\nflask==1.0\n"),
        "base.txt": "django==1.0\n-r loop.txt\n",
        "loop.txt": "-r base.txt\njinja2==2.0\n",
        "sub/keep": "",
    })
    assert names(i) == ["django", "flask", "jinja2"]
    assert unread_at(i) == {("requirements.txt", n) for n in (2, 3, 4, 5, 6)}
    assert i.manifests == ["base.txt", "loop.txt", "requirements.txt"]


def test_include_forms_relative_and_absolute(tmp_path):
    i = inv(tmp_path, {
        "requirements.txt": f'--requirement=a/one.in\n-rtwo.in\n-r "with space.in"\n-r {(tmp_path / "abs.in").as_posix()}\n',
        "a/one.in": "-r ../up.in\none==1\n", "up.in": "up==1\n", "two.in": "two==1\n",
        "with space.in": "spaced==1\n", "abs.in": "abs==1\n"})
    assert names(i) == ["abs", "one", "spaced", "two", "up"] and not i.unread, i.unread


def test_constraint_group(tmp_path):
    i = inv(tmp_path, {"requirements.txt": "-c pins.lst\ndjango\n", "pins.lst": "django==1.0\n-r more.lst\n",
                       "more.lst": "flask==1.0\n", "constraints.txt": "jinja2==2.0\n"})
    assert {(r.name, r.group) for r in i.requirements} == {
        ("django", "main"), ("django", "constraint"), ("flask", "constraint"), ("jinja2", "constraint")}


@pytest.mark.parametrize("files", [
    {"requirements.txt": "-c shared.lst\n-r shared.lst\n", "shared.lst": "django==1.0\n"},
    {"requirements.txt": "-r shared.lst\n", "requirements-x.txt": "-c shared.lst\n", "shared.lst": "django==1.0\n"},
    {"constraints.txt": "django==1.0\n", "requirements.txt": "-r constraints.txt\n"},
    {"requirements-app.txt": "django==1.0\n", "requirements.txt": "-c requirements-app.txt\n"},
    {"requirements-dev.txt": "django==1.0\n", "requirements.txt": "-r requirements-dev.txt\n"},
])
def test_stronger_reading_wins_and_file_is_read_once(tmp_path, files):
    i = inv(tmp_path, files)
    assert [(r.name, r.group) for r in i.requirements] == [("django", "main")]


def test_dev_groups_match_whole_segments(tmp_path):
    i = inv(tmp_path, {"requirements-dev.txt": "a==1\n", "requirements/test.txt": "b==1\n",
                       "requirements_docs.txt": "c==1\n", "requirements-lint.txt": "d==1\n",
                       "requirements-devices.txt": "e==1\n", "requirements-latest.txt": "f==1\n"})
    assert {r.name: r.group for r in i.requirements} == {
        "a": "dev", "b": "dev", "c": "dev", "d": "dev", "e": "main", "f": "main"}


def test_requirements_dir_beats_runtime_name(tmp_path):
    i = inv(tmp_path, {"requirements/runtime.txt": "django==1.0\n"})
    assert names(i) == ["django"] and not i.runtimes and not i.unread


def test_setup_py_literal_and_computed(tmp_path):
    i = inv(tmp_path, {"setup.py": (
        "from setuptools import setup\n"
        "REQS = [\n    'Django==1.0',\n    'flask>=1 ; os_name == \"nt\"',\n]\n"
        "setup(name='x', install_requires=REQS, python_requires='>=3.8',\n"
        "      extras_require={'dev': ['pytest'], 'mail': ['jinja2==2.0'], 'all': base + ['y']},\n"
        "      tests_require=['nose'], setup_requires=['wheel'])\n")})
    assert {(r.name, r.group, r.line) for r in i.requirements} == {
        ("django", "main", 3), ("flask", "main", 4), ("pytest", "dev", 7), ("jinja2", "optional", 7),
        ("nose", "dev", 8), ("wheel", "build", 8)}
    assert [(p.source, p.spec, p.line) for p in i.runtimes] == [("requires-python", ">=3.8", 6)]
    assert unread_at(i) == {("setup.py", 7)}
    assert i.manifests == ["setup.py"]


@pytest.mark.parametrize("body", [
    "R = ['a']\nR.append('b')\nsetup(install_requires=R)\n",
    "R = ['a']\nR += ['b']\nsetup(install_requires=R)\n",
    "R = ['a']\nif x:\n    R = ['b']\nsetup(install_requires=R)\n",
    "R = ['a']\nS = R\nS.append('b')\nsetup(install_requires=R)\n",
    "R = ['a']\nR[0] = 'b'\nsetup(install_requires=R)\n",
    "R = ['a']\nfrom other import *\nsetup(install_requires=R)\n",
    "R = ['a']\ndef f():\n    global R\n    R = []\nsetup(install_requires=R)\n",
    "R = ['a']\nglobals()['R'] = []\nsetup(install_requires=R)\n",
    "setup(install_requires=open('r.txt').read().split())\n",
    "setup(**kwargs)\n",
    "setup(extras_require={**more})\n",
    "setup(install_requires=[f'django=={v}'])\n",
    "setup(python_requires=PY)\n",
    "run_it()\n",
    "def broken(:\n",
])
def test_setup_py_computed_is_unread(tmp_path, body):
    i = inv(tmp_path, {"setup.py": "from setuptools import setup\n" + body})
    assert i.unread and all(u.file == "setup.py" for u in i.unread), i
    assert not i.requirements, i.requirements


def test_setup_py_is_never_executed(tmp_path):
    marker = tmp_path / "ran"
    inv(tmp_path, {"setup.py": f"open({marker.as_posix()!r}, 'w').close()\nimport setuptools\nsetuptools.setup()\n"})
    assert not marker.exists()


def test_setup_cfg(tmp_path):
    i = inv(tmp_path, {"setup.cfg": (
        "[metadata]\nname = x\n\n[options]\ninstall_requires =\n    Django==1.0\n    # note\n"
        "    flask >=1 ; os_name == \"nt\"\npython_requires = >=3.7\nsetup_requires = wheel; cython\n\n"
        "[options.extras_require]\ntest = pytest\nmail =\n    jinja2\n")})
    assert {(r.name, r.group, r.line) for r in i.requirements} == {
        ("django", "main", 6), ("flask", "main", 8), ("wheel", "build", 10), ("cython", "build", 10),
        ("pytest", "dev", 13), ("jinja2", "optional", 15)}
    assert [(p.source, p.spec, p.line) for p in i.runtimes] == [("requires-python", ">=3.7", 9)]
    assert not i.unread, i.unread
    assert i.manifests == ["setup.cfg"]


@pytest.mark.parametrize("text", [
    "[options]\ninstall_requires = file: reqs.txt\n",
    "[options]\ninstall_requires = attr: pkg.REQS\n",
    "[options]\npython_requires = attr: pkg.PY\n",
    "[options.extras_require]\nx = file: reqs.txt\n",
    "[options]\nextras_require = file: reqs.txt\n",
    "[options]\ninstall_requires = a\ninstall_requires = b\n",
    "install_requires = a\n",
])
def test_setup_cfg_unread(tmp_path, text):
    i = inv(tmp_path, {"setup.cfg": text})
    assert i.unread and not i.requirements and not i.runtimes, i


def test_runtime_files(tmp_path):
    i = inv(tmp_path, {"runtime.txt": "python-3.8.18\n", "a/runtime.txt": "3.9",
                       ".python-version": "# local\n3.9.1\n2.7\nsystem\n"})
    assert {(p.source, p.spec, p.file, p.line) for p in i.runtimes} == {
        ("runtime.txt", "3.8.18", "runtime.txt", 1), ("runtime.txt", "3.9", "a/runtime.txt", 1),
        (".python-version", "3.9.1", ".python-version", 2), (".python-version", "2.7", ".python-version", 3)}
    assert unread_at(i) == {(".python-version", 4)}
    assert i.manifests == [] and i.lockfiles == []


def test_dockerfile_from(tmp_path):
    i = inv(tmp_path, {
        "Dockerfile": "FROM python:3.8-slim AS build\nFROM build\nFROM node:20\n",
        "api.dockerfile": "ARG V=3.7\nFROM --platform=linux/amd64 docker.io/library/python:${V}\n",
        "Dockerfile.digest": "FROM python@sha256:" + "a" * 64 + "\n",
        "Containerfile": "ARG V\nFROM python:${V}\nFROM ${BASE}\nFROM mirror.example.com/python:3.6\n"
                         "FROM python:latest\nFROM python:3.11@sha256:" + "a" * 64 + "\n"
                         "FROM python:${W:-3.10}-alpine\nFROM \\\n  python:3.12\n",
        "Dockerfile.md": "FROM python:2.7\n",
    })
    assert {(p.file, p.spec, p.line) for p in i.runtimes} == {
        ("Dockerfile", "3.8", 1), ("api.dockerfile", "3.7", 2), ("Containerfile", "3.11", 6),
        ("Containerfile", "3.10", 7), ("Containerfile", "3.12", 8)}
    assert unread_at(i) == {("Dockerfile.digest", 1), ("Containerfile", 2), ("Containerfile", 3),
                            ("Containerfile", 4), ("Containerfile", 5)}
    assert i.manifests == []


def test_skipped_directories(tmp_path):
    i = inv(tmp_path, {".venv/requirements.txt": "a==1\n", "node_modules/x/requirements.txt": "b==1\n",
                       "env/pyvenv.cfg": "", "env/requirements.txt": "c==1\n", "x.egg-info/requirements.txt": "d==1\n",
                       "build/setup.py": "x", "ok/requirements.txt": "e==1\n"})
    assert names(i) == ["e"] and i.manifests == ["ok/requirements.txt"] and not i.unread


def test_hostile_input(tmp_path):
    make_tree(tmp_path, {"requirements-big.txt": "a==1\n" * 700_000,
                         "requirements.txt/inner": "x",
                         "requirements-long.txt": "a==1 " + " " * 1_000_000 + "#\nflask\n",
                         "requirements-spaces.txt": "-r " + "x" * 1_000_000 + "\nb ==" + "1" * 100_000 + "\n",
                         "setup.py": "x = " + "(" * 100_000,
                         "setup.cfg": "[" * 1000, "Dockerfile": "FROM python:" + "1." * 500_000 + "\n"})
    i = inv(tmp_path)
    big = [u for u in i.unread if u.file == "requirements-big.txt"]
    assert len(big) == 1 and "2 MB" in big[0].why
    assert "flask" in names(i)
    assert {"setup.py", "setup.cfg", "requirements-long.txt", "requirements-spaces.txt", "Dockerfile"} <= {
        u.file for u in i.unread}


def test_continuations_and_comments(tmp_path):
    (tmp_path / "requirements.txt").write_bytes(
        b"# a comment \\\r\ndjango==1.0\r\nflask==1.0 \\\r\n# comment ends it\r\njinja2==2.0\r\n"
        b"pkg @ https://example.com/p.zip#sha256=ab\r\nwerkzeug==1 \\")
    i = inv(tmp_path)
    assert names(i) == ["django", "flask", "jinja2", "pkg", "werkzeug"] and not i.unread, i
    assert [r.url for r in i.requirements if r.name == "pkg"] == ["https://example.com/p.zip#sha256=ab"]


def test_duplicate_names_are_all_kept(tmp_path):
    i = inv(tmp_path, {"requirements.txt": 'django==1.0; os_name=="nt"\ndjango==2.0; os_name!="nt"\n'})
    assert [(r.spec, r.line) for r in i.requirements] == [("==1.0", 1), ("==2.0", 2)]


def test_reader_failure_is_unread(tmp_path, monkeypatch):
    def boom(*a):
        raise RuntimeError("secret")
    monkeypatch.setitem(manifests.READERS, "setup.py", ("manifest", boom))
    i = inv(tmp_path, {"setup.py": "", "requirements.txt": "django\n"})
    assert unread_at(i) == {("setup.py", 1)} and names(i) == ["django"]


def test_cached_on_project(tmp_path):
    p = PyProject(make_tree(tmp_path, {"requirements.txt": "django\n"}))
    assert read_inventory(p) is read_inventory(p)


def _link_file(link, target):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")


def _link_dir(link, target):
    """A symlink, or on Windows without that privilege a junction."""
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        winapi = pytest.importorskip("_winapi")
        winapi.CreateJunction(str(target), str(link))


def test_file_symlinks_out_of_the_root_are_not_read(tmp_path):
    root = make_tree(tmp_path / "root", {"app.py": "", "requirements-a.txt": "-r inc.lst\n"})
    make_tree(tmp_path / "out", {"secret.txt": "leaked==1\n"})
    _link_file(root / "requirements.txt", tmp_path / "out" / "secret.txt")
    _link_file(root / "inc.lst", tmp_path / "out" / "secret.txt")
    _link_file(root / "runtime.txt", tmp_path / "out" / "secret.txt")
    i = inv(root)
    assert not i.requirements and not i.runtimes
    assert {u.file for u in i.unread} == {"requirements.txt", "requirements-a.txt", "runtime.txt"}


def test_linked_requirements_directory_outside_the_root(tmp_path):
    root = make_tree(tmp_path / "root", {"requirements-a.txt": "-r requirements/base.txt\n"})
    make_tree(tmp_path / "out", {"base.txt": "leaked==1\n"})
    _link_dir(root / "requirements", tmp_path / "out")
    i = inv(root)
    assert not i.requirements
    assert {u.file for u in i.unread} == {"requirements", "requirements-a.txt"}


def test_linked_requirements_directory_inside_the_root(tmp_path):
    root = make_tree(tmp_path, {"deps/base.txt": "django==1.0\n"})
    _link_dir(root / "requirements", root / "deps")
    i = inv(root)
    assert names(i) == ["django"] and not i.unread


def test_link_loop_terminates(tmp_path):
    root = make_tree(tmp_path, {"a/requirements.txt": "django==1.0\n"})
    _link_dir(root / "a" / "again", root)
    i = inv(root)
    assert names(i) == ["django"]


def test_a_linked_name_does_not_weaken_the_file(tmp_path):
    root = make_tree(tmp_path, {"requirements.txt": "django==1.0\n"})
    _link_file(root / "constraints.txt", root / "requirements.txt")
    assert [(r.name, r.group) for r in inv(root).requirements] == [("django", "main")]


def test_setup_cfg_repeated_item_lines(tmp_path):
    i = inv(tmp_path, {"setup.cfg": "[options]\ninstall_requires =\n    a\n    a\n"})
    assert [r.line for r in i.requirements] == [3, 4]


# -- fix round 1 ---------------------------------------------------------------------------------------------------
def _timed(tmp_path, files):
    make_tree(tmp_path, files)
    start = time.perf_counter()
    i = inv(tmp_path)
    assert time.perf_counter() - start < 5
    return i


def test_setup_cfg_many_keys_is_linear(tmp_path):
    i = _timed(tmp_path, {"setup.cfg": "[options.extras_require]\n" + "".join(f"k{j} = a\n" for j in range(10_000))})
    assert len(i.requirements) == 10_000 and i.requirements[-1].line == 10_001


def test_setup_cfg_many_items_is_linear(tmp_path):
    i = _timed(tmp_path, {"setup.cfg": "[options]\ninstall_requires =\n" + "    a\n    # c\n\n" * 20_000})
    assert len(i.requirements) == 20_000 and i.requirements[-1].line == 3 + 3 * 19_999


@pytest.mark.parametrize("call", ["setup()", "setup(install_requires=v7999)"])
def test_setup_py_name_chain_is_linear(tmp_path, call):
    body = "".join(f"v{j}={{'k':v{j + 1}}}\n" for j in range(8_000))
    i = _timed(tmp_path, {"setup.py": f"from setuptools import setup\n{body}print(v0)\n{call}\n"})
    assert not i.requirements
    assert bool(i.unread) == (call != "setup()")


def test_setup_py_doubling_is_unread_not_expanded(tmp_path):
    body = "a0 = ['six']\n" + "".join(f"a{j} = a{j - 1} + a{j - 1}\n" for j in range(1, 60))
    i = _timed(tmp_path, {"setup.py": f"from setuptools import setup\n{body}setup(install_requires=a59)\n"})
    assert i.unread and not i.requirements


@pytest.mark.parametrize("body", [
    # one list, many groups or markers
    "R = [" + "'a'," * 3000 + "]\nsetup(extras_require={" + "".join(f"'k:x{j}': R," for j in range(3000)) + "})\n",
    # one big string, many elements
    "S = " + repr("a" * 150_000) + "\nsetup(extras_require={" + "".join(f"'k:x{j}': S," for j in range(20_000)) + "})\n",
])
def test_setup_py_shared_value_expansion_is_capped(tmp_path, body):
    i = _timed(tmp_path, {"setup.py": "from setuptools import setup\n" + body})
    assert any("too many" in u.why for u in i.unread), i.unread[:3]
    assert len(i.requirements) <= 100_000


def test_setup_py_repeated_reference_is_read_once(tmp_path):
    i = _timed(tmp_path, {"setup.py": "from setuptools import setup\nR = [" + "'a'," * 3000 + "]\n"
                          + "setup(install_requires=R)\n" * 3000})
    assert len(i.requirements) == 3000 and not i.unread


def _spy_filesystem(monkeypatch, marker):
    """Record, and refuse, any filesystem call on a path holding ``marker``."""
    seen = []

    def guard(fn):
        def call(path, *args, **kwargs):
            if isinstance(path, (str, bytes, os.PathLike)) and marker in os.fsdecode(path):
                seen.append((fn.__name__, os.fsdecode(path)))
                raise OSError("refused by the test")
            return fn(path, *args, **kwargs)
        return call

    for target, names_ in ((os, ("stat", "lstat", "open", "scandir", "listdir", "readlink")),
                           (os.path, ("realpath", "isfile", "isdir", "exists")),
                           (Path, ("resolve", "stat", "is_file", "is_dir", "exists", "open")),
                           (builtins, ("open",)), (io, ("open",))):
        for name in names_:
            monkeypatch.setattr(target, name, guard(getattr(target, name)))
    for name in ("_getfinalpathname", "_findfirstfile"):
        if hasattr(os.path, name):
            monkeypatch.setattr(os.path, name, guard(getattr(os.path, name)))
    return seen


@pytest.mark.parametrize("line", [
    "-r //attacker.invalid/s/r.txt", "-c \\\\attacker.invalid\\s\\c.txt", "-r \\/attacker.invalid/s/r.txt",
    "-r /\\attacker.invalid\\s", "//attacker.invalid/s/pkg", "-e //attacker.invalid/s/p",
    "-e \\\\attacker.invalid\\s\\p", "--requirement=//attacker.invalid/s/r.txt",
    "-r \\\\?\\UNC\\attacker.invalid\\s\\r.txt", "-r //./attacker.invalid", "-r \\??\\UNC\\attacker.invalid\\s",
    '-r "\\\\\\\\attacker.invalid\\\\s\\\\r.txt"', "-r file://attacker.invalid/s/r.txt",
    "-e file:\\\\attacker.invalid\\s", "-r ../attacker.invalid/r.txt", "-r sub/../../attacker.invalid",
    "-e ../attacker.invalid", "../attacker.invalid/pkg", "-r /attacker.invalid/r.txt",
    "-r C:/attacker.invalid/r.txt", "-r C:attacker.invalid", "-r Z:\\attacker.invalid\\r.txt",
])
def test_outside_targets_are_never_touched(tmp_path, monkeypatch, line):
    make_tree(tmp_path, {"requirements.txt": line + "\nflask==1.0\n"})
    seen = _spy_filesystem(monkeypatch, "attacker")
    i = inv(tmp_path)
    assert seen == []
    assert ("requirements.txt", 1) in unread_at(i), i
    assert "flask" in names(i)


@pytest.mark.skipif(os.name != "nt", reason="Windows device names")
@pytest.mark.parametrize("line", [
    "-r CON", "-r nul", "-r sub/COM1", "-r aux.txt", "-r LPT9 .txt", "-c Prn:x", "-e ./con", "./NUL/pkg",
])
def test_device_names_are_not_opened(tmp_path, monkeypatch, line):
    make_tree(tmp_path, {"requirements.txt": line + "\n", "sub/keep": ""})
    seen = []
    real = manifests._Scan.inside
    monkeypatch.setattr(manifests._Scan, "inside", lambda self, p: seen.append(p) or real(self, p))
    i = inv(tmp_path)
    assert ("requirements.txt", 1) in unread_at(i), i
    assert {p.name for p in seen} <= {"requirements.txt", "sub"}, seen


def test_absolute_and_dotted_paths_inside_the_root_are_read(tmp_path):
    i = inv(tmp_path, {"requirements.txt": f"-r sub/../a.lst\n-r {tmp_path / 'b.lst'}\n-r sub/../sub/c.lst\n",
                       "a.lst": "a==1\n", "b.lst": "b==1\n", "sub/c.lst": "-r ../d.lst\n", "d.lst": "d==1\n"})
    assert names(i) == ["a", "b", "d"] and not i.unread, i.unread


@pytest.mark.parametrize("body", [
    "def go(R):\n    setup(install_requires=R)\ngo(['django==1.0'])\n",
    "(lambda R: setup(install_requires=R))(['django==1.0'])\n",
    "def go(*R):\n    setup(install_requires=R)\n",
    "def go(**R):\n    setup(install_requires=R)\n",
    "def go(*, R=1):\n    setup(install_requires=R)\n",
    "match load():\n    case R:\n        pass\nsetup(install_requires=R)\n",
    "match load():\n    case [*R]:\n        pass\nsetup(install_requires=R)\n",
    "match load():\n    case {**R}:\n        pass\nsetup(install_requires=R)\n",
    "try:\n    pass\nexcept E as R:\n    pass\nsetup(install_requires=R)\n",
    "for R in x:\n    pass\nsetup(install_requires=R)\n",
    "with x as R:\n    pass\nsetup(install_requires=R)\n",
    "if (R := load()):\n    pass\nsetup(install_requires=R)\n",
    "[1 for R in x]\nsetup(install_requires=R)\n",
    "del R\nsetup(install_requires=R)\n",
    "def f():\n    def g():\n        nonlocal R\nsetup(install_requires=R)\n",
    "def f():\n    global R\nsetup(install_requires=R)\n",
    "import R\nsetup(install_requires=R)\n",
    "from x import y as R\nsetup(install_requires=R)\n",
    "class R:\n    pass\nsetup(install_requires=R)\n",
    "R.extend(load())\nsetup(install_requires=R)\n",
])
def test_setup_py_any_second_binding_is_unread(tmp_path, body):
    i = inv(tmp_path, {"setup.py": "from setuptools import setup\nR = ['six']\n" + body})
    assert i.unread and not i.requirements, i


def test_setup_py_annotated_assignment_is_not_a_literal(tmp_path):
    i = inv(tmp_path, {"setup.py": "from setuptools import setup\nR: list = ['six']\nsetup(install_requires=R)\n"})
    assert i.unread and not i.requirements


@pytest.mark.parametrize("body", [
    "s = setup\ns(install_requires=['django==1.0'])\nsetup()\n",
    "run(setup, install_requires=['django==1.0'])\nsetup()\n",
    "import functools\nfunctools.partial(setup, install_requires=['django==1.0'])()\nsetup()\n",
    "import setuptools\ns = setuptools.setup\ns(install_requires=['django==1.0'])\nsetup()\n",
    "import setuptools as st\nrun(st.setup)\nst.setup()\n",
    "from distutils.core import setup as go\nx = [go]\ngo()\n",
    "import setuptools\ns = setuptools\ns.setup(install_requires=['django==1.0'])\nsetup()\n",
    "import setuptools as st\ngetattr(st, 'setup')(install_requires=['django==1.0'])\nsetup()\n",
])
def test_setup_py_setup_used_as_a_value_is_unread(tmp_path, body):
    i = inv(tmp_path, {"setup.py": "from setuptools import setup\n" + body})
    assert i.unread and all(u.file == "setup.py" for u in i.unread), i


def test_setup_py_every_setup_call_is_read(tmp_path):
    i = inv(tmp_path, {"setup.py": "import setuptools\nif x:\n    setuptools.setup(install_requires=['a'])\n"
                                   "else:\n    setuptools.setup(install_requires=['b'])\n"})
    assert names(i) == ["a", "b"] and not i.unread


@pytest.mark.parametrize("name, group", [
    ("requirements.in", "main"), ("dev-requirements.txt", "dev"), ("requirements_dev.in", "dev"),
    ("test.requirements.txt", "dev"), ("base-requirements.txt", "main"), ("test-constraints.txt", "constraint"),
    ("prod_constraints.in", "constraint"), ("Requirements-Prod.TXT", "main"), ("requirements/base.in", "main"),
    ("requirements/dev.in", "dev"), ("requirements/constraints.in", "constraint"), ("api/py.requirements.in", "main"),
    ("requirements2.txt", "main"), ("requirementsdev.txt", "main"), ("constraints2.txt", "constraint"),
])
def test_discovered_file_names(tmp_path, name, group):
    i = inv(tmp_path, {name: "django==1.0\n"})
    assert [(r.name, r.group) for r in i.requirements] == [("django", group)]
    assert i.manifests == [name]


def test_other_file_names_are_not_discovered(tmp_path):
    i = inv(tmp_path, {n: "django==1.0\n" for n in (
        "myrequirementsdoc.txt", "myconstraints.txt", "requirements.md", "notes.in",
        "requirements/sub/notes.txt")})
    assert not i.requirements and not i.manifests and not i.unread


def test_in_and_txt_are_both_read(tmp_path):
    i = inv(tmp_path, {"requirements.in": "django\n", "requirements.txt": "django==1.0\n"})
    assert [(r.file, r.spec) for r in i.requirements] == [("requirements.in", ""), ("requirements.txt", "==1.0")]


def test_setup_cfg_long_line_of_carriage_returns_is_unread(tmp_path):
    """configparser splits on newlines only, so splitlines() would not see this line's length."""
    (tmp_path / "setup.cfg").write_bytes(b"[options]\na" + b"\r" * 40_000 + b"b\n")
    i = inv(tmp_path, {})
    assert [u.why for u in i.unread] == ["has a line too long to read"]


@pytest.mark.parametrize("text, listed", [
    ("[flake8]\nmax-line-length = 100\n", False), ("[metadata]\nname = x\n", False), ("", False),
    ("[options]\nzip_safe = false\n", True), ("[options.extras_require]\nx = a\n", True),
    ("[options.extras-require]\nx = a\n", True),
])
def test_setup_cfg_listed_only_with_options(tmp_path, text, listed):
    assert inv(tmp_path, {"setup.cfg": text}).manifests == (["setup.cfg"] if listed else [])


@pytest.mark.parametrize("data", [b"[", b"a = 1\n", b"x\x00y", b"a" * (3 * 1024 * 1024)])
def test_setup_cfg_unreadable_is_still_reported(tmp_path, data):
    (tmp_path / "setup.cfg").write_bytes(data)
    i = inv(tmp_path)
    assert unread_at(i) == {("setup.cfg", 1)} and i.manifests == []


def test_linked_directory_outside_the_root_is_reported(tmp_path):
    root = make_tree(tmp_path / "root", {"app.py": ""})
    make_tree(tmp_path / "out", {"requirements.txt": "leaked==1\n"})
    _link_dir(root / "vendored_deps", tmp_path / "out")
    i = inv(root)
    assert not i.requirements
    assert [u.file for u in i.unread] == ["vendored_deps"]


# -- the name of a direct reference ----------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "pkg @ https://github.com/o/r/archive/refs/tags/pkg@1.2.3.tar.gz",
    "pkg@https://h.example.com/s?mail=a@b.example",
    "pkg @ https://h.example.com/@scope/a-1.0.whl",
    "pkg[extra] @ file:///home/me@corp/x-1.0.whl",
    "pkg @ https://proxy.example.com/https://h.example.com/a-1.0.whl",
    "pkg @ s3://bucket/a@b/x-1.0.whl",
    "pkg @ https://h.example.com/a.tar.gz#sha256=ab&x=@y",
    "pkg @ git+git@github.com:o/r.git",
    "pkg @ git+git@github.com:o/r.git@v1",
    'pkg @ https://h.example.com/a@b.whl ; python_version > "3"',
    "pkg   @   https://h.example.com/a@b.whl",
])
def test_a_direct_reference_with_an_at_keeps_its_name(tmp_path, line):
    i = inv(tmp_path, {"requirements.txt": line + "\n"})
    (r,) = i.requirements
    assert r.name == "pkg" and not i.unread


@pytest.mark.parametrize("line", [
    "zqmka@h.example.com/s",
    "zqmka@host.com://o/r.git",
    "https://zqmka @ h.example.com/s",
    "zqmka@@https://h.example.com/s",
    "zqmka@b @ https://h.example.com/s",
    "zqmka@git+git@github.com",
    "zqmka@git+other@github.com:o/r.git",
    "zqmka @ https://h.example.com/a b@c",
    "https://bob:p#egg=zqmka@h.example.com/r.git",
    "zqmka:x @ https://h.example.com/s",
])
def test_no_name_is_taken_from_a_broken_reference(tmp_path, line):
    i = inv(tmp_path, {"requirements.txt": line + "\n"})
    assert all("zqmka" not in r.name for r in i.requirements)


@pytest.mark.parametrize("url, ref", [("git+git@github.com:o/r.git", ""), ("git+git@github.com:o/r.git@v1", "v1")])
def test_the_ref_of_an_scp_style_git_url(tmp_path, url, ref):
    (r,) = inv(tmp_path, {"requirements.txt": f"pkg @ {url}\n"}).requirements
    assert (r.vcs, r.ref, r.url) == ("git", ref, url)
