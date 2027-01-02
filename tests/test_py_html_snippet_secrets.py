"""A setup.py line reaches the HTML report only when it is shown to hold no part of a URL that could carry a secret.

The markers are made up and match no provider's format.
"""
import html
import re
import time

import pytest

from pyfix import make_tree
from core import html_report
from core.snippet_secrets import has_credentials
from core.models import Finding

MARK = "zq" + "mka"
HIDDEN = "(line not shown:"


def page(tmp_path, source, name="setup.py", line=1, rule="SECRET-005", language="python"):
    """Every line of the file as the snippets of the report show it."""
    make_tree(tmp_path, {name: source})
    html_report._file_lines.cache_clear()
    html_report._hidden_lines.cache_clear()
    got = [html_report._render_finding_snippet(Finding(rule, "low", "t", "d", name, n), tmp_path, language)
           for n in range(line, source.count("\n") + 1, 1)]
    return "".join(got)


# one source per way of writing a secret into a URL; ``S`` stands for the marker
LEAKS = {
    "path": "U = 'https://pypi.example.com/S/me/'\n",
    "path-slash-host": "U = 'https://pypi.example.com/S'\n",
    "query": "U = 'https://h.example.com?k=S'\n",
    "fragment": "U = 'https://h.example.com#S'\n",
    "userinfo": "U = 'https://S@h.example.com'\n",
    "password": "U = 'https://u:S@h.example.com/'\n",
    "not-a-host": "U = 'https://S'\n",
    "no-scheme": "U = 'pypi.example.com/S/simple'\n",
    "no-scheme-user": "U = 'bob:S@pypi.example.com'\n",
    "protocol-relative": "U = '//pypi.example.com/S'\n",
    "address": "U = '10.0.0.1:8080/S'\n",
    "comment": "U = 1  # https://pypi.example.com/S/\n",
    "comment-alone": "# pip install -i https://bob:S@h.example.com\nU = 1\n",
    "docstring": '"""\nInstall from https://pypi.example.com/S/\n"""\n',
    "bytes": "U = b'https://u:S@h.example.com'\n",
    "escaped": "U = 'https:\\x2f\\x2fh.example.com\\x2fS'\n",
    "adjacent": "U = ('https://bob:'\n     'S@h.example.com')\n",
    "adjacent-one-line": "U = 'https://bob:' 'S@h.example.com'\n",
    "concatenated": "U = 'https://bob:' + 'S@h.example.com'\n",
    "concatenated-lines": "U = ('https://bob:' +\n     'S' +\n     '@h.example.com')\n",
    "scheme-split": "A = 'https:'\nB = '//S@h.example.com'\n",
    "variable": "T = 'S'\nU = 'https://pypi.example.com/' + T + '/simple'\n",
    "variable-after": "def f():\n    return 'https://h.example.com/' + T\nT = 'S'\n",
    "variable-chain": "A = 'S'\nB = A\nC = B.strip()\nU = 'https://h.example.com/%s' % C\n",
    "fstring": "T = 'S'\nU = f'https://h.example.com/{T}'\n",
    "format": "T = 'S'\nU = 'https://{}@h.example.com'.format(T)\n",
    "format-keyword": "T = 'S'\nU = 'https://{t}@h.example.com'.format(t=T)\n",
    "mapping": "C = {'t': 'S'}\nU = 'https://h.example.com/%(t)s' % C\n",
    "locals": "token = 'S'\nU = 'https://h.example.com/{token}'.format(**locals())\n",
    "globals": "token = 'S'\nU = 'https://h.example.com/' + globals()['tok' + 'en']\n",
    "base-first": "BASE = 'https://h.example.com'\nT = 'S'\nU = BASE + '/' + T\n",
    "base-join": "base = 'https://h.example.com'\nT = 'S'\nU = urljoin(base, T)\n",
    "base-literal": "BASE = 'https://h.example.com'\nU = BASE + '/S/'\n",
    "base-augmented": "U = 'https://h.example.com/'\nT = 'S'\nU += T\n",
    "list-join": "P = ['https://h.example.com']\nP.append('S')\nU = '/'.join(P)\n",
    "list-items": "P = ['https://h.example.com', 'S']\nU = '/'.join(P)\n",
    "extend-call": "P = []\nT = 'S'\nP.append('https://h.example.com/' + T)\n",
    "loop": "U = []\nfor t in ['S']:\n    U.append('https://h.example.com/' + t)\n",
    "parameter": "def mk(t):\n    return 'https://h.example.com/%s' % t\nU = mk('S')\n",
    "parameter-default": "def mk(t='S'):\n    return 'https://h.example.com/' + t\n",
    "function-base": "def base():\n    return 'https://h.example.com'\nT = 'S'\nU = base() + T\n",
    "class-attribute": "class C:\n    token = 'S'\nU = 'https://h.example.com/' + C.token\n",
    "attribute": "import types\nc = types.ModuleType('c')\nc.token = 'S'\nU = 'https://h.example.com/' + c.token\n",
    "environ-default": "import os\nT = os.environ.get('T', 'S')\nU = 'https://h.example.com/' + T\n",
    "returned": "def token():\n    return 'S'\nU = 'https://h.example.com/' + token()\n",
    "item": "C = {}\nC['u'] = 'https://h.example.com/'\nT = 'S'\nU = C['u'] + T\n",
    "imported-join": "import posixpath\nT = 'S'\nU = posixpath.join('https://h.example.com', T)\n",
    "global-statement": "B = 'https://h.example.com/'\nT = 'S'\ndef f():\n    global B\n    B += T\n",
    "lambda": "mk = lambda t: 'https://h.example.com/' + t\nU = mk('S')\n",
    "comprehension": "U = ['https://h.example.com/' + t for t in ['S']]\n",
    "keyword-arguments": "def mk(**kw):\n    return 'https://h.example.com/{t}'.format(**kw)\nU = mk(t='S')\n",
    "function-alias": "def mk(t):\n    return 'https://h.example.com/' + t\ng = mk\nU = g('S')\n",
    "partial": "def mk(t):\n    return 'https://h.example.com/' + t\ng = partial(mk)\nU = g('S')\n",
    "list-alias": "P = ['https://h.example.com']\nQ = P\nQ.append('S')\nU = '/'.join(P)\n",
    "constructor": "class C:\n    def __init__(self, t):\n        self.u = 'https://h.example.com/' + t\nC('S')\n",
    "urlunparse": "U = urlunparse(('https', 'h.example.com', '/S', '', '', ''))\n",
    "urlunsplit-name": "T = 'S'\nU = urlunsplit(('https', 'h.example.com', T, '', ''))\n",
    "environ-item": "import os\nos.environ['T'] = 'S'\nU = 'https://h.example.com/' + os.environ['T']\n",
    "module-dict": "T = 'S'\nU = 'https://h.example.com/' + sys.modules[__name__].__dict__['T']\n",
    "parts-without-scheme": "A = 'bob:'\nB = 'S'\nU = 'https://' + A + B + '@h.example.com'\n",
    "after-semicolon": "U = 'https://h.example.com;S'\n",
    "at-host-alone": "B = 'S'\nU = B + '@h.example.com'\nV = 'https://' + U\n",
    "tuple": "A, B = 'S', 'x'\nU = 'https://h.example.com/' + A\n",
    "walrus": "if (T := 'S'):\n    U = 'https://h.example.com/' + T\n",
    "with": "with open('S') as fh:\n    U = 'https://h.example.com/' + fh.read()\n",
    "setup-link": "from setuptools import setup\nT = 'S'\nsetup(dependency_links=['https://h.example.com/' + T])\n",
    "setup-requirement": "from setuptools import setup\nsetup(install_requires=['a @ https://h.example.com/S/a.whl'])\n",
    "not-python": "print 'x'\nT = 'S'\n",
    "not-python-multiline": "print 'x'\nU = '''\nS\n'''\n",
}


@pytest.mark.parametrize("source", list(LEAKS.values()), ids=list(LEAKS))
def test_no_part_of_a_url_secret_is_shown(tmp_path, source):
    got = page(tmp_path, source.replace("S", MARK))
    assert HIDDEN in got and MARK not in got


@pytest.mark.parametrize("source, shown", [
    ("A = 1\nKEY = 'zqmka'\n", "zqmka"),
    ("from setuptools import setup\nsetup(name='zqmka', url='https://github.com/o/r')\n", None),
    ("from setuptools import setup\nsetup(\n    name='zqmka',\n    url='https://github.com/o/r',\n)\n", "zqmka"),
    ("from setuptools import setup\nsetup(\n    install_requires=[\n        'zqmka>=1',\n"
     "        'a @ https://h.example.com/x/a.whl',\n    ],\n)\n", "zqmka"),
    ("HOME = 'https://h.example.com'\nKEY = 'zqmka'\n", "zqmka"),
    ("HOME = 'https://h.example.com/'  # zqmka\n", "zqmka"),
    ("U = 'zqmka?x@y'\n", "zqmka"),
    ("import os\nKEY = 'zqmka'\nos.system('make')\n", "zqmka"),
    ("author_email = 'zqmka@example.com'\n", "zqmka"),
], ids=["no-url", "one-line-setup", "setup-lines", "requirement-list", "plain-host", "plain-host-comment", "at",
        "other-call", "email"])
def test_lines_that_hold_no_url_secret_stay(tmp_path, source, shown):
    got = page(tmp_path, source)
    if shown is None:
        assert HIDDEN in got
    else:
        assert shown in got


@pytest.mark.parametrize("path", ["setup.py", "app/setup.py", "app/SETUP.PY"])
def test_any_setup_py(tmp_path, path):
    got = page(tmp_path, f"U = 'https://h.example.com/{MARK}'\n", name=path)
    assert HIDDEN in got and MARK not in got


@pytest.mark.parametrize("name", ["noxfile.py", "tasks/conf.pyw", "a.pyi"])
@pytest.mark.parametrize("url", ["https://bob:S@h.example.com", "git+ssh://S@h.example.com/r",
                                 "https://bob:S/x@h.example.com", "https://bob:x#S@h.example.com"])
def test_credentials_in_another_python_file(tmp_path, name, url):
    got = page(tmp_path, f"run('pip install -i {url.replace('S', MARK)}')\nA = 1\n", name=name)
    assert HIDDEN in got and MARK not in got


@pytest.mark.parametrize("name, language, line", [
    ("noxfile.py", "python", "U = 'https://h.example.com/zqmka?q=1'"),
    ("noxfile.py", "python", "U = 'https://h.example.com:8080/x' + 'zqmka@y'"),
])
def test_other_snippets_are_unchanged(tmp_path, name, language, line):
    assert "zqmka" in page(tmp_path, line + "\n", name=name, language=language)


@pytest.mark.parametrize("name, language, line", [
    ("app.js", "javascript", "const u = 'https://bob:zqmka@h.example.com';"),
    ("main.tf", "infra", "url = \"https://bob:zqmka@h.example.com\""),
    ("setup.py.txt", "python", "U = 'https://bob:zqmka@h.example.com'"),
])
def test_other_snippets_keep_the_line_and_mask_the_password(tmp_path, name, language, line):
    got = page(tmp_path, line + "\n", name=name, language=language)
    assert "h.example.com" in got and "****" in got and HIDDEN not in got and "zqmka" not in got


@pytest.mark.parametrize("source", [
    "A = 'https://h.example.com/'\n" + "".join(f"v{i} = v{i - 1} + 'x'\n" for i in range(1, 5000)) + "v0 = A\n",
    "".join(f"v{i} = v{i + 1}\n" for i in range(5000)) + "U = 'https://h.example.com/' + v0\n",
    "U = '" + "a:" * 200_000 + "'\n",
    "U = '" + "a." * 200_000 + "'\n",
    "U = '" + "@a." * 100_000 + "'\n",
    "# " + "://a" * 100_000 + "\n",
    "U = " + "+".join(["'a'"] * 20_000) + "\n",
    "x = " + "(" * 500 + "1" + ")" * 500 + "\n",
], ids=["forward", "backward", "colons", "dots", "ats", "schemes", "sum", "deep"])
def test_hiding_is_linear_and_never_raises(tmp_path, source):
    make_tree(tmp_path, {"setup.py": source})
    html_report._hidden_lines.cache_clear()
    started = time.time()
    html_report._hidden_lines(tmp_path / "setup.py")
    assert time.time() - started < 10


# -- time -----------------------------------------------------------------------------------------------------------
_MANY = ",".join(f"v{i}" for i in range(8000))
_HEAD = "import os\nos.system('make')\n"


@pytest.mark.parametrize("source", [
    f"{_HEAD}{_MANY} = {_MANY}\nU = 'https://h.example.com/' + v0\n",
    f"{_HEAD}a = b = c = [{_MANY}, a, b, c]\nU = 'https://h.example.com/' + a\n",
    f"{_HEAD}mk = lambda {_MANY}: 'https://h.example.com/' + v0\n",
    "def f(" + ",".join(f"p{i}=(v{i} := 1)" for i in range(4000)) + "):\n"
    "    return 'https://h.example.com/' + " + " + ".join(f"p{i}" for i in range(4000)) + "\n",
], ids=["tuple", "chain", "lambda", "defaults"])
def test_one_statement_with_many_names_is_fast(tmp_path, source):
    make_tree(tmp_path, {"setup.py": source})
    html_report._hidden_lines.cache_clear()
    started = time.time()
    html_report._hidden_lines(tmp_path / "setup.py")
    assert time.time() - started < 1


# -- a statement with no literal has nothing to hide ----------------------------------------------------------------
DOWNLOAD = """import os
import tarfile
import urllib.request
from setuptools.command.build_py import build_py
class Fetch(build_py):
    def fetch(self, name):
        url = 'https://github.com/o/r/releases/download/%s' % name
        path, _ = urllib.request.urlretrieve(url)
        with tarfile.open(path) as t:
            t.extractall(self.build_lib)
    def run(self):
        self.fetch(name=self.distribution)
        os.system(self.command + self.build_lib)
        build_py.run(self)
"""


def test_a_statement_without_a_literal_stays(tmp_path):
    got = html.unescape(re.sub("<[^>]+>", "", page(tmp_path, DOWNLOAD)))
    for text in ("urlretrieve(url)", "tarfile.open(path)", "t.extractall(self.build_lib)",
                 "os.system(self.command + self.build_lib)", "def run(self):", "build_py.run(self)"):
        assert text in got
    assert "releases/download" not in got


@pytest.mark.parametrize("source", [
    "def f(t):\n    U = 'https://h.example.com/' + t\n    g(U)  # zqmka\n",
    "def f(t):\n    U = 'https://h.example.com/' + t\n    g(U,\n      t,  # zqmka\n      U)\n",
    "def f(t) -> 'zqmka':\n    return 'https://h.example.com/' + t\n",
    "def f(t):\n    U = 'https://h.example.com/' + t\n    g(U); h('zqmka')\n",
    "def f(t):\n    U = 'https://h.example.com/' + t\n    g(U, 8675309)\n",
], ids=["comment", "comment-inside", "return-annotation", "shared-line", "number"])
def test_a_comment_or_literal_of_a_hidden_statement_is_not_shown(tmp_path, source):
    got = page(tmp_path, source)
    assert HIDDEN in got and "zqmka" not in got and "8675309" not in got


# -- shell variables in setup.py ------------------------------------------------------------------------------------
PIP = "os.system('pip install -i https://$T@h.example.com/simple x')\n"


@pytest.mark.parametrize("source", [
    "import os\nos.environ['T'] = 'zqmka'\n" + PIP,
    "import os\nos.environ['T'] = 'zqmka'\n" + PIP.replace("$T", "${T}"),
    "import os\nos.environ.setdefault('T', 'zqmka')\n" + PIP,
    "import os\nos.putenv('T', 'zqmka')\n" + PIP,
    "import os\nos.environ.update(T='zqmka')\n" + PIP,
    "import os\nos.environ.update({'T': 'zqmka'})\n" + PIP,
    "import os, subprocess\nenv = dict(os.environ)\nenv['T'] = 'zqmka'\n" + PIP,
    "import os, subprocess\nenv = {'T': 'zqmka'}\n" + PIP,
    "import os, subprocess\nenv = dict(os.environ, T='zqmka')\n" + PIP,
    "import os\nKEY = 'zqmka'\nos.environ['T'] = KEY\n" + PIP,
    "import os\nT = 'zqmka'\nos.system('pip install -i https://${T:-x}@h.example.com/simple x')\n",
], ids=["item", "braces", "setdefault", "putenv", "update", "update-dict", "env-item", "env-dict", "env-keyword",
        "through-a-name", "python-name"])
def test_a_value_that_reaches_a_url_as_a_shell_variable_is_hidden(tmp_path, source):
    got = page(tmp_path, source)
    assert HIDDEN in got and "zqmka" not in got


def test_an_environment_value_no_url_reads_stays(tmp_path):
    assert "zqmka" in page(tmp_path, "import os\nos.environ['OTHER'] = 'zqmka'\n" + PIP)


# -- a user part split on one line, in other Python files ------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "U = 'https://oauth2:' + os.environ.get('T', 'zqmka') + '@h.example.com/o/r'",
    "U = 'https://oauth2:' + 'zqmka' + '@h.example.com'",
    "U = 'https://bob:' 'zqmka@h.example.com'",
    'U = "https://bob:" "zqmka@h.example.com"',
    "U = 'https://' + 'zqmka' + '@h.example.com'",
    "U = f'https://bob:' f'{x}zqmka@h.example.com'",
    "U = 'https://bob:%s' % 'zqmka' + '@h.example.com'",
    "U = 'https://bob' + ':zqmka@h.example.com'",
])
def test_a_split_user_part_is_hidden(tmp_path, line):
    got = page(tmp_path, line + "\n", name="noxfile.py")
    assert HIDDEN in got and "zqmka" not in got


@pytest.mark.parametrize("line", [
    "U = 'https://h.example.com' + path  # zqmka",
    "U = ['https://h.example.com', 'zqmka@example.com']",
    "U = 'https://h.example.com/x'; m = 'zqmka@example.com'",
])
def test_an_address_beside_a_url_stays(tmp_path, line):
    assert "zqmka" in page(tmp_path, line + "\n", name="noxfile.py")


@pytest.mark.parametrize("line", ["U = '" + "://a'" * 100_000, "U = '://" + "a" * 200_000 + "' @",
                                  "U = '://a'" + " " * 200_000 + "@", "x = '" + "://'+" * 100_000 + "@"],
                         ids=["quotes", "long-host", "spaces", "joins"])
def test_a_long_line_of_another_python_file_is_fast(line):
    started = time.time()
    has_credentials(line)
    assert time.time() - started < 1


# -- a user part with no password, in a URL that also names a branch or version ---------------------------------------
@pytest.mark.parametrize("line", [
    "session.install('git+https://zqmka@github.com/acme/lib@main')",
    "session.install(\"lib @ git+https://zqmka@github.com/acme/lib.git@v1.2#egg=lib\")",
    "U = 'https://zqmka@h.example.com/x?to=me@example.com'",
])
def test_a_token_before_a_ref_is_hidden(tmp_path, line):
    got = page(tmp_path, line + "\n", name="noxfile.py")
    assert HIDDEN in got and "zqmka" not in got


def test_a_ref_without_a_user_part_stays(tmp_path):
    assert "zqmka" in page(tmp_path, "session.install('git+https://github.com/acme/zqmka@main')\n", name="noxfile.py")
