"""Manifest readers: requirements, setup files, runtime files.

Every vulnerable or unpinned manifest here is written into tmp_path at test time.
"""
import os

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
