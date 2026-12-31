"""The login of plain PHP pages. The negatives come first: none of them may ever read as protected."""
import time

import pytest

from checks.php.login import EFFECT, PROOF, UNKNOWN, Step, judge
from checks.php.pages import inert
from checks.php.project import build
from core.owasp_web import owasp_for
from languages.php.analyzers import PhpCodeAnalyzer

# a login that writes the session key only after a passed password_verify
LOGIN = """<?php
session_start();
require 'db.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $stmt = $pdo->prepare('select * from users where name = ?');
    $stmt->execute([$_POST['name']]);
    $user = $stmt->fetch();
    if ($user && password_verify($_POST['password'], $user['hash'])) {
        session_regenerate_id(true);
        $_SESSION['uid'] = $user['id'];
        header('Location: index.php');
        exit;
    }
    $error = 'Wrong name or password';
}
?>
<form method="post"><input name="name"><input name="password" type="password"></form>
"""
DB = "<?php\n$pdo = new PDO('sqlite:app.db');\n"
TEST = "if (!isset($_SESSION['uid'])) {\n    header('Location: login.php');\n    exit;\n}\n"
CHECK = "<?php\nsession_start();\n" + TEST
BODY = "require 'db.php';\n$pdo->exec('delete from notes where id = ' . (int) $_GET['id']);\necho 'done';\n"
ADMIN = CHECK + BODY


def scan(root, site, login=True):
    """The analysis of a site of several files; every test site has a login page and a database file."""
    for rel, text in {**({"login.php": LOGIN, "db.php": DB} if login else {}), **site}.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return PhpCodeAnalyzer(root).analyze()


def state(result, path="/p.php"):
    return next(r.meta["auth"]["state"] for r in result.routes if r.path == path)


def why(result, path="/p.php"):
    return next(r.meta["auth"]["reasons"][0] for r in result.routes if r.path == path)


def page(body):
    return {"p.php": "<?php\n" + body}


def with_auth(auth, before="require 'auth.php';\n"):
    return {"p.php": "<?php\n" + before + BODY, "auth.php": "<?php\nsession_start();\n" + auth}


def keyed(write, key="uid"):
    """A page with a sound check whose key is also written by another file."""
    return {**page("session_start();\n" + TEST.replace("uid", key) + BODY), "other.php": "<?php\nsession_start();\n" + write}


FUNCTION = "function require_login() {\n    if (!isset($_SESSION['uid'])) { header('Location: login.php'); exit; }\n}\n"

NEGATIVES = {
    # the check does not stop anyone
    "no exit after header": page("session_start();\nif (!isset($_SESSION['uid'])) {\n    header('Location: login.php');\n}\n" + BODY),
    "return in an included file": with_auth("if (!isset($_SESSION['uid'])) {\n    header('Location: login.php');\n    return;\n}\n"),
    "return in a function": page("session_start();\nfunction need() { if (!isset($_SESSION['uid'])) { return; } }\nneed();\n" + BODY),
    "a bool nobody reads": page("session_start();\nfunction logged_in() { return isset($_SESSION['uid']); }\nlogged_in();\n" + BODY),
    "defined, never called": page("session_start();\n" + FUNCTION + BODY),
    "exit inside a condition": page("session_start();\nif (!isset($_SESSION['uid'])) {\n    if ($_GET['strict']) { exit; }\n}\n" + BODY),
    "exit only in one branch": page("session_start();\nif (!isset($_SESSION['uid'])) {\n    if ($x) { header('Location: a.php'); } else { exit; }\n}\n" + BODY),
    "continue in a loop": page("session_start();\nforeach ([1] as $i) {\n    if (!isset($_SESSION['uid'])) { continue; }\n}\n" + BODY),
    # throw that may be caught
    "throw inside try": page("session_start();\ntry {\n    if (!isset($_SESSION['uid'])) { throw new Exception('no'); }\n} catch (Exception $e) {}\n" + BODY),
    "throw in an include inside try": with_auth("if (!isset($_SESSION['uid'])) { throw new Exception('no'); }\n", "try { require 'auth.php'; } catch (Exception $e) {}\n"),
    "throw in a branch with try": page("session_start();\nif (!isset($_SESSION['uid'])) { try { throw new Exception('no'); } catch (Exception $e) {} }\n" + BODY),
    "throw with an exception handler": page("session_start();\nset_exception_handler(function ($e) { echo 'x'; });\nif (!isset($_SESSION['uid'])) { throw new Exception('no'); }\n" + BODY),
    # too late
    "after a query": page("session_start();\nrequire 'db.php';\n$rows = $pdo->query('select * from notes');\n" + TEST),
    "after output": page("session_start();\necho '<h1>Notes</h1>';\n" + TEST + BODY),
    "after html": {"p.php": "<html><h1>Notes</h1>\n<?php\nsession_start();\n" + TEST + BODY},
    "after a branch that works and leaves": page("session_start();\nrequire 'db.php';\nif (isset($_GET['export'])) { $pdo->query('select * from users'); exit; }\n" + TEST + BODY),
    "after a conditional query": page("session_start();\nrequire 'db.php';\nif ($_POST) { $pdo->exec('delete from notes'); }\n" + TEST),
    "a query in the included file first": with_auth("require 'db.php';\n$pdo->exec('update hits set n = n + 1');\n" + TEST),
    "output in the included file first": with_auth("echo '<nav>';\n" + TEST),
    "a header file first": {"p.php": "<?php\nrequire 'header.php';\n" + TEST + BODY, "header.php": "<html><body>\n"},
    # the wrong test
    "inverted": page("session_start();\nif (isset($_SESSION['uid'])) { header('Location: login.php'); exit; }\n" + BODY),
    "inverted empty": page("session_start();\nif (!empty($_SESSION['uid'])) exit;\n" + BODY),
    "or with a client value": page("session_start();\nif (!(isset($_SESSION['uid']) || isset($_GET['token']))) exit;\n" + BODY),
    "and that lets one case through": page("session_start();\nif (!isset($_SESSION['uid']) && $_GET['debug'] != 1) exit;\n" + BODY),
    "and only for POST": page("session_start();\nif ($_SERVER['REQUEST_METHOD'] == 'POST' && !isset($_SESSION['uid'])) exit;\n" + BODY),
    "a cookie": page("if (!isset($_COOKIE['uid'])) exit;\n" + BODY),
    "a parameter": page("if (!isset($_GET['uid'])) exit;\n" + BODY),
    "a cookie compared": page("if ($_COOKIE['admin'] != '1') die('no');\n" + BODY),
    "one of two keys is a parameter": page("session_start();\nif (!isset($_SESSION['uid'], $_GET['a'])) exit;\n" + BODY),
    "isset of the whole session": page("session_start();\nif (!isset($_SESSION)) exit;\n" + BODY),
    "a computed key": page("session_start();\nif (!isset($_SESSION[$_GET['k']])) exit;\n" + BODY),
    "a comment": page("// if (!isset($_SESSION['uid'])) exit;\n" + BODY),
    # conditional
    "only in one branch": page("session_start();\nif ($_GET['private']) {\n" + TEST + "}\n" + BODY),
    "only for POST": {"p.php": "<?php\nif ($_SERVER['REQUEST_METHOD'] === 'POST') { require 'auth.php'; }\n" + BODY, "auth.php": CHECK},
    "in a loop": page("session_start();\nwhile ($i++ < $n) {\n" + TEST + "}\n" + BODY),
    "a call in a branch": page("session_start();\n" + FUNCTION + "if ($_POST) require_login();\n" + BODY),
    "a call that may not run": page("session_start();\n" + FUNCTION + "$x && require_login();\n" + BODY),
    "a caller that skips with a constant": {"p.php": "<?php\ndefine('NO_LOGIN', 1);\nrequire 'auth.php';\n" + BODY, "auth.php": "<?php\nsession_start();\nif (!defined('NO_LOGIN')) {\n" + TEST + "}\n"},
    "a return before the check in the include": with_auth("if (defined('NO_LOGIN')) return;\n" + TEST),
    "a return before the check in the function": page("session_start();\nfunction need($skip = false) { if ($skip) return; if (!isset($_SESSION['uid'])) exit; }\nneed(true);\n" + BODY),
    "a check two calls down": page("session_start();\n" + FUNCTION + "function boot() { require_login(); }\nboot();\n" + BODY),
    # what was not read
    "an include by a computed path": page("require $_GET['module'] . '.php';\n" + BODY),
    "a computed include before nothing": page("require CONFIG_DIR . '/auth.php';\n" + BODY),
    "include that may fail": {**with_auth(TEST, "include 'auth.php';\n")},
    "include_once that may fail": {**with_auth(TEST, "include_once 'auth.php';\n")},
    "an unread function": page("require_login();\n" + BODY),
    "an unread class": page("Auth::requireLogin();\n" + BODY),
    "a method of an unknown object": page("$auth->check();\n" + BODY),
    "an unread function before the check": page("session_start();\nboot_app();\n" + TEST + BODY),
    "a computed call": page("session_start();\n$f = $_GET['f'];\n$f();\n" + TEST + BODY),
    "a syntax error": page("session_start();\nif (!isset($_SESSION['uid']) { exit; }\n" + BODY),
    "goto": page("session_start();\ngoto work;\n" + TEST + "work:\n" + BODY),
    "files that include each other": {"p.php": "<?php\nrequire 'a.php';\n" + BODY, "a.php": "<?php\nrequire 'b.php';\n", "b.php": "<?php\nrequire 'a.php';\n"},
    # the key is written without a password
    "no write found": keyed("echo 1;\n", "nothing"),
    "a short echo tag first": {"p.php": "<?php session_start(); ?><?= $title ?><?php\n" + TEST + BODY},
    "a secret printed before leaving": page("if ($_GET['x']) { echo $settings['key']; exit; }\nsession_start();\n" + TEST + BODY),
    "a generator, which a call does not run": page("session_start();\nfunction g() { if (!isset($_SESSION['uid'])) exit; yield 1; }\ng();\n" + BODY),
    "an eval": keyed("eval($code);\n"),
    "a cart": keyed("$_SESSION['cart'][] = $_POST['item'];\n", "cart"),
    "a language": keyed("$_SESSION['lang'] = $_GET['lang'];\n", "lang"),
    "a csrf token": keyed("$_SESSION['token'] = bin2hex(random_bytes(16));\n", "token"),
    "a last page": keyed("$_SESSION['last'] = $_SERVER['REQUEST_URI'];\n", "last"),
    "written before the password is checked": keyed("$_SESSION['uid'] = $_POST['id'];\nif (!password_verify($_POST['p'], $hash)) { exit; }\n"),
    "written when the password is wrong": keyed("if (!password_verify($_POST['p'], $hash)) { $_SESSION['uid'] = 0; }\n"),
    "written after a check that goes on": keyed("if (!password_verify($_POST['p'], $hash)) { echo 'no'; }\n$_SESSION['uid'] = 1;\n"),
    "written after or": keyed("if (password_verify($_POST['p'], $hash) || $_POST['guest']) { $_SESSION['uid'] = 1; }\n"),
    "written after md5": keyed("if (md5($_POST['p']) == $hash) { $_SESSION['uid'] = 1; }\n"),
    "written in a helper": keyed("function sign_in($id) { $_SESSION['uid'] = $id; }\nif (password_verify($_POST['p'], $hash)) { sign_in(1); }\n"),
    "a registration": keyed("$hash = password_hash($_POST['p'], PASSWORD_DEFAULT);\n$_SESSION['uid'] = 5;\n"),
    "a password_verify of the project": keyed("function password_verify($a, $b) { return true; }\nif (password_verify($_POST['p'], 'x')) { $_SESSION['uid'] = 1; }\n"),
    "a dynamic key": keyed("$_SESSION[$_GET['k']] = $_GET['v'];\n"),
    "array_merge": keyed("$_SESSION = array_merge($_SESSION, $_POST);\n"),
    "the whole session": keyed("$_SESSION = $_POST;\n"),
    "added to the whole session": keyed("$_SESSION += $_GET;\n"),
    "a reference": keyed("$s = &$_SESSION;\n$s['uid'] = 1;\n"),
    "a reference to the key": keyed("$u = &$_SESSION['uid'];\n$u = $_GET['u'];\n"),
    "a reference in a loop": keyed("foreach ($_SESSION as &$v) { $v = 1; }\n"),
    "a reference parameter": keyed("function fill(&$s) { $s['uid'] = 1; }\nfill($_SESSION);\n"),
    "given to an unknown method": keyed("$importer->load($_SESSION);\n"),
    "extract": keyed("extract($_GET);\n"),
    "session_decode": keyed("session_decode($_COOKIE['data']);\n"),
    "variable variables": keyed("foreach ($_GET as $k => $v) { $$k = $v; }\n"),
    "GLOBALS": keyed("$GLOBALS['_SESSION']['uid'] = $_GET['u'];\n"),
    "parse_str into it": keyed("parse_str($_SERVER['QUERY_STRING'], $_SESSION);\n"),
    "a list": keyed("[$_SESSION['uid']] = [$_GET['u']];\n"),
    "a foreach target": keyed("foreach ($_GET as $_SESSION['uid']) {}\n"),
    "a property of it": keyed("$_SESSION['uid']->name = $_GET['u'];\n"),
    "false is set": keyed("$_SESSION['uid'] = false;\n"),
    "preg_match into it": keyed("preg_match('/(.*)/', $_GET['u'], $_SESSION['uid']);\n"),
}


@pytest.mark.parametrize("name", NEGATIVES)
def test_not_protected(tmp_path, name):
    assert state(scan(tmp_path, NEGATIVES[name])) != "protected"


@pytest.mark.parametrize("name", ["include that may fail", "an unread function", "a computed include before nothing",
                                  "a cart", "a dynamic key", "return in an included file", "a cookie compared",
                                  "after a query", "only in one branch", "a method of an unknown object"])
def test_unknown_where_a_check_may_be(tmp_path, name):
    assert state(scan(tmp_path, NEGATIVES[name])) == "unknown"


POSITIVES = {
    "php 8 in the page": {"p.php": ADMIN},
    "php 5 in the page": page("session_start();\nif (empty($_SESSION['uid'])) {\n    header(\"Location: login.php\");\n    die();\n}\nmysql_connect('localhost', 'app');\nmysql_query('delete from notes');\n"),
    "short tags and alternative syntax": {"p.php": "<?\nsession_start();\nif (!isset($_SESSION['uid'])):\n    die('Please log in');\nendif;\n?>\n<h1>Secret</h1>\n"},
    "return in the page": page("session_start();\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); return; }\n" + BODY),
    "throw": page("session_start();\nif (!isset($_SESSION['uid'])) { throw new RuntimeException('no'); }\n" + BODY),
    "die in the include": with_auth("if (!isset($_SESSION['uid'])) die('no');\n"),
    "require in auth.php": {"p.php": "<?php\nrequire 'auth.php';\n" + BODY, "auth.php": CHECK},
    "require_once with __DIR__": {"p.php": "<?php\nrequire_once __DIR__ . '/inc/auth.php';\n" + BODY, "inc/auth.php": CHECK},
    "a function that redirects and exits": {"p.php": "<?php\nrequire_once 'functions.php';\nsession_start();\nrequire_login();\n" + BODY, "functions.php": "<?php\n" + FUNCTION},
    "a function with a redirect helper": page("session_start();\nfunction redirect($to) { header('Location: ' . $to); exit(); }\nif (!isset($_SESSION['uid'])) { redirect('login.php'); }\n" + BODY),
    "a class method": {"p.php": "<?php\nrequire_once 'auth.php';\nAuth::requireLogin();\n" + BODY, "auth.php": "<?php\nclass Auth { public static function requireLogin() { session_start(); if (empty($_SESSION['uid'])) { header('Location: login.php'); exit; } } }\n"},
    "a method of an object": {"p.php": "<?php\nrequire_once 'auth.php';\n$auth = new Auth();\n$auth->check();\necho 'Secret';\n", "auth.php": "<?php\nclass Auth { public function check() { if (!isset($_SESSION['uid'])) die(); } }\n"},
    "a front file that includes others": {"p.php": "<?php\nrequire 'inc/bootstrap.php';\n" + BODY, "inc/bootstrap.php": "<?php\nerror_reporting(E_ALL);\ndefine('APP', 1);\nrequire_once __DIR__ . '/config.php';\nrequire_once __DIR__ . '/auth.php';\n", "inc/config.php": "<?php\n$db = mysqli_connect('localhost', 'app') or die('down');\nmysqli_set_charset($db, 'utf8');\n", "inc/auth.php": CHECK},
    "a database set up first": page("session_start();\ntry { $pdo = new PDO('sqlite:app.db'); } catch (PDOException $e) { die('down: ' . $e->getMessage()); }\n" + TEST + "$pdo->exec('delete from notes');\n"),
    "a role after the session": page("session_start();\nif (!isset($_SESSION['uid'])) { exit; }\nif ($_SESSION['uid'] != 1) { exit; }\n" + BODY),
}


@pytest.mark.parametrize("name", POSITIVES)
def test_protected(tmp_path, name):
    result = scan(tmp_path, POSITIVES[name])
    assert state(result) == "protected", why(result)
    assert not [f for f in result.findings if f.check_id == "AUTH-001" and f.route.path == "/p.php"]


@pytest.mark.parametrize("write", [
    "if (password_verify($_POST['p'], $hash)) { $_SESSION['uid'] = 1; }\n",
    "if (!password_verify($_POST['p'], $hash)) { die('no'); }\n$_SESSION['uid'] = 1;\n",
    "if (!$user || !password_verify($_POST['p'], $hash)) {\n    $error = 1;\n} else {\n    $_SESSION['uid'] = 1;\n}\n",
    "if (password_verify($_POST['p'], $hash) === false) { exit; }\n$_SESSION['uid'] = 1;\n",
    "if (!$user) { echo 'a'; } elseif (!password_verify($_POST['p'], $hash)) { echo 'b'; } else { $_SESSION['uid'] = 1; }\n",
    "foreach ($users as $u) {\n    if (!password_verify($_POST['p'], $u['h'])) continue;\n    $_SESSION['uid'] = $u['id'];\n}\n",
    "$_SESSION = [];\nsession_destroy();\n", "$_SESSION = array();\n", "$_SESSION['uid'] = null;\nunset($_SESSION['uid']);\n",
    "$copy = $_SESSION;\necho $_SESSION['uid'], \"{$_SESSION['uid']}\";\n$name = 'u' . $_SESSION['uid'];\n",
])
def test_writes_that_leave_the_key_proven(tmp_path, write):
    result = scan(tmp_path, keyed(write))
    assert state(result) == "protected", why(result)


@pytest.mark.parametrize("files", [
    {".htaccess": "AuthType Basic\nRequire valid-user\n"}, {".user.ini": "auto_prepend_file=guard.inc\n"},
])
def test_a_login_of_the_web_server(tmp_path, files):
    assert state(scan(tmp_path, {**page(BODY), **files})) == "unknown"


def test_code_that_was_not_read_may_write_the_session(tmp_path):
    result = scan(tmp_path, keyed("function f() { $_SESSION['uid'] = ( ; }\n"))
    assert state(result) != "protected"


def test_which_files_are_pages(tmp_path):
    result = scan(tmp_path, {
        "index.php": "<?php echo 'hi';", "header.php": "<html>", "show.php": "<?php require 'header.php';\necho 1;",
        "functions.php": "<?php function f() { echo $_GET['a']; }", "config.php": "<?php $a = 1;",
        "action.php": "<?php mail($_POST['to'], 'x', 'y');", "inc.php": "<?php require 'action.php'; echo 1;",
    }, login=False)
    assert sorted(r.path for r in result.routes) == ["/action.php", "/inc.php", "/index.php", "/show.php"]


def test_a_web_root(tmp_path):
    result = scan(tmp_path, {
        "public/index.php": "<?php require __DIR__ . '/../src/a.php';", "public/a.php": "<?php echo 1;",
        "src/a.php": "<?php function f() {}",
        "public/front.php": "<?php require '../vendor/autoload.php'; $app = require '../bootstrap/app.php';",
    }, login=False)
    assert sorted(r.path for r in result.routes) == ["/a.php", "/index.php"]


@pytest.mark.parametrize("site, finding", [
    (page("require 'db.php';\n$pdo->exec('delete from notes where id = ' . (int) $_GET['id']);\n"), "medium"),
    (page("file_put_contents('votes.txt', 'x', FILE_APPEND);\necho 'ok';\n"), "medium"),
    (page("require 'db.php';\n$q = $pdo->prepare('select * from notes where id = ?');\n$q->execute([$_GET['id']]);\n"), "low"),
    (page("echo $_GET['name'];\n"), "low"),
    (page("echo 'About us';\n"), None),
])
def test_open_pages_and_auth_001(tmp_path, site, finding):
    result = scan(tmp_path, site)
    assert state(result) == "unprotected", why(result)
    found = [f for f in result.findings if f.check_id == "AUTH-001" and f.route.path == "/p.php"]
    assert [(f.severity, f.confidence) for f in found] == ([(finding, "REVIEW")] if finding else [])


def test_unknown_is_review_and_counted(tmp_path):
    result = scan(tmp_path, {**page("require_login();\necho 1;\n"), "q.php": "<?php echo 'hi';", "r.php": ADMIN})
    (found,) = [f for f in result.findings if f.check_id == "AUTH-001" and f.route.path == "/p.php"]
    assert found.confidence == "REVIEW" and "require_login" in found.description
    note = next(n for n in result.notes if n.startswith("Login of plain PHP pages"))
    assert "(4): 1 protected, 1 unprotected (1 of them open with no finding), 2 unknown" in note
    assert "require_login() runs is not known (1)" in note


def test_route_marks(tmp_path):
    result = scan(tmp_path, {"p.php": ADMIN, "api.php": "<?php header('Content-Type: application/json');\necho '[]';"})
    routes = {r.path: r for r in result.routes}
    assert routes["/p.php"].auth_decorators and routes["/p.php"].methods == ["GET"]
    assert routes["/api.php"].meta["api_surface"] is True and routes["/login.php"].meta["api_surface"] is False
    assert routes["/login.php"].methods == ["GET", "POST"]


@pytest.mark.parametrize("body, confidence", [
    ("if (!isset($_SESSION['uid'])) {\n    header('Location: login.php');\n}\n" + BODY, None),
    ("if (empty($_SESSION['uid'])) header('location: /');\n" + BODY, None),
    ("if (!$_SESSION['uid']) { header('Location: /'); }\necho 'x';\n", None),
    # no login writes this key after a password, so it may not be a login check
    ("if (!$_SESSION['admin']) { header('Location: /'); }\necho 'x';\n", "REVIEW"),
    ("if (!isset($_SESSION['uid'])) { header('Location: /'); }\nif (isset($_SESSION['uid'])) { echo 'x'; }\n", "REVIEW"),
])
def test_authz_004(tmp_path, body, confidence):
    (found,) = [f for f in scan(tmp_path, page(body)).findings if f.check_id == "PHP-AUTHZ-004"]
    assert (found.confidence, found.file) == (confidence, "p.php")
    assert owasp_for("PHP-AUTHZ-004")["2025"].startswith("A01")


@pytest.mark.parametrize("body", [
    TEST + BODY, "if (!isset($_SESSION['uid'])) { header('Location: /'); }\nexit;\n",
    "if (isset($_SESSION['uid'])) { header('Location: home.php'); }\necho 'form';\n",
    "if (!isset($_SESSION['uid'])) { header('Location: /'); redirect_now(); }\necho 'x';\n",
    "if (!isset($_SESSION['uid'])) { header('Location: /'); } else { echo 'x'; }\n",
])
def test_authz_004_quiet(tmp_path, body):
    assert not [f for f in scan(tmp_path, page(body)).findings if f.check_id == "PHP-AUTHZ-004"]


@pytest.mark.parametrize("steps, complete, expected", [
    ([Step(PROOF, "a")], True, "protected"), ([Step(PROOF, "a")], False, "unknown"),
    ([Step(UNKNOWN, "u"), Step(PROOF, "a")], True, "unknown"), ([Step(PROOF, "a"), Step(UNKNOWN, "u")], True, "unknown"),
    ([Step(EFFECT, "e"), Step(PROOF, "a")], True, "unknown"), ([Step(PROOF, "a"), Step(EFFECT, "e")], True, "protected"),
    ([Step(EFFECT, "e")], True, "unprotected"), ([], True, "unprotected"), ([], False, "unknown"),
    ([Step("other", "x")], True, "unknown"),
])
def test_judge(steps, complete, expected):
    assert judge(steps, complete).state == expected


def test_three_thousand_files_and_cycles_end(tmp_path):
    site = {f"p{i}.php": "<?php\nrequire 'auth.php';\nrequire 'a.php';\necho 1;\n" for i in range(3000)}
    site.update({"auth.php": CHECK, "a.php": "<?php require 'b.php';", "b.php": "<?php require 'a.php';\nrequire_once 'b.php';"})
    result = scan(tmp_path, site)
    assert state(result, "/p2999.php") == "protected"


WIDE = {
    "a wide array": "$a = [" + "$_SESSION['uid'], " * 30000 + "];\n",
    "a long chain": "$a = $_SESSION['uid']" + " . $_SESSION['uid']" * 5000 + ";\n",
    "deep brackets": "$a = " + "(" * 3000 + "$_SESSION['uid']" + ")" * 3000 + ";\n",
    "many writes": "$_SESSION['n'] = 1;\n" * 30000,
    "many elseif": "if ($a) {}" + " elseif ($a) { exit; }" * 8000 + "\n",
    "many echoes before exit": "if ($a) {" + "echo 'x';" * 30000 + " exit; }\n",
    "deep blocks": "{" * 3000 + "}" * 3000 + "\n",
    "a long condition": "if (" + "isset($_GET['a']) && " * 5000 + "1) { exit; }\n",
    "a long assignment": "$a = " * 3000 + "f() or die();\n",
}


@pytest.mark.parametrize("name", WIDE)
def test_hostile_input_ends_in_time(tmp_path, name):
    started = time.monotonic()
    scan(tmp_path, {**page("session_start();\n" + TEST + WIDE[name]), "q.php": "<?php\n" + WIDE[name] + "echo 1;\n"})
    assert time.monotonic() - started < 40


HASHED = "if (password_verify($_POST['p'], $hash)) { $_SESSION['uid'] = 1; }\n"
CFG = "<?php\n$conf = ['key' => 'k'];\n"
CHECKED = "session_start();\n" + TEST + BODY


def before(code, **files):
    """A page that does `code` and then has a sound check."""
    return {**page("session_start();\n" + code + TEST + BODY), **{k + ".php": "<?php\n" + v for k, v in files.items()}}


def prepended(text, ini="auto_prepend_file = pre.php\n"):
    return {**page(CHECKED), ".user.ini": ini, "pre.php": "<?php\n" + text}


# (never protected, the sound page next to it)
TWINS = {
    "die with data": (before("require 'c.php';\nif (isset($_GET['d'])) die($conf['key']);\n", c=CFG[6:]),
                      before("if (isset($_GET['d'])) die('closed');\n")),
    "or die with data": (before("$ok = isset($_GET['x']) or die($conf);\n"),
                         before("$c = mysqli_connect('h') or die('down: ' . mysqli_connect_error());\n")),
    "a helper that dies with data": (
        before("require 'f.php';\nif (isset($_GET['d'])) { out($_SERVER); }\n",
               f="function out($x) { die(json_encode($x)); }\n"),
        before("require 'f.php';\n$c = mysqli_connect('h') or fail('down');\n",
               f="function fail($x) { http_response_code(500); die(json_encode(['e' => $x])); }\n")),
    "die of the environment": (before("if ($_GET['d']) { die(getenv('DB_PASSWORD')); }\n"),
                               before("if ($_GET['d']) { die(); }\n")),
    "a constant printed": (before("if ($_GET['d']) { echo DB_PASSWORD; exit; }\n"),
                           before("if ($_GET['d']) { echo 'closed'; exit; }\n")),
    "a thrown message": (before("require 'c.php';\nif ($_GET['d']) { throw new RuntimeException($conf['key']); }\n",
                                c=CFG[6:]),
                         before("if ($_GET['d']) { throw new RuntimeException('closed'); }\n")),
    "a header with a secret": (before("if ($_GET['d']) { header('X-K: ' . getenv('K')); exit; }\n"),
                               before("if (!isset($_SERVER['HTTPS'])) { header('Location: https://' . $_SERVER['HTTP_HOST']); exit; }\n")),
    "a session write by name": (keyed("$f = 'session_decode';\n$f($_POST['s']);\n"),
                                keyed("$f = 'trim';\n$f($_POST['s']);\n" + HASHED)),
    "call_user_func": (keyed("call_user_func('session_decode', $_POST['s']);\n"),
                       keyed("call_user_func('trim', $_POST['s']);\n" + HASHED)),
    "a joined name": (keyed("$f = 'ex' . 'tract';\n$f($_POST);\n"),
                      keyed("if ($_GET['a'] == 'extract') { echo 1; }\n" + HASHED)),
    "an alias": (keyed("use function session_decode as sd;\nsd($_POST['s']);\n"),
                 keyed("use function trim as sd;\nsd($_POST['s']);\n" + HASHED)),
    "create_function": (keyed("$f = create_function('', '$_SESSION[\"uid\"] = 1;');\n"),
                        keyed("$f = create_function('$a', 'return $a;');\n" + HASHED)),
    "assert a string": (keyed("assert('$_SESSION[\"uid\"] = 1');\n"), keyed("assert($x > 0);\n" + HASHED)),
    "preg_replace e": (keyed("preg_replace('/x/e', 'count_it()', 'x');\n"),
                       keyed("preg_replace('/x/i', 'y', 'x');\n" + HASHED)),
    "a constant variable name": (keyed("function f() { ${'_SESSION'}['uid'] = 1; }\nf();\n"),
                                 keyed("function f() { ${'x'}['uid'] = 1; }\nf();\n" + HASHED)),
    "a computed function": (keyed("$f($_SESSION['uid']);\n"), keyed("$f = 'trim';\n$f($name);\n" + HASHED)),
    "a computed method": (keyed("$o->{$m}($_SESSION['uid']);\n"), keyed("$o->{$m}($name);\n" + HASHED)),
    "a computed class": (keyed("new $c($_SESSION['uid']);\n"), keyed("new $c($name);\n" + HASHED)),
    "preg_filter": (keyed("preg_filter('/a/', 'b', 'a', -1, $_SESSION['uid']);\n"),
                    keyed("preg_filter('/a/', 'b', $_SESSION['uid']);\n" + HASHED)),
    "a prepended file that works": (prepended("mysql_query('delete from t');\n"), prepended("error_reporting(0);\n")),
    "a prepended file outside": (prepended("", "auto_prepend_file = /etc/x.php\n"),
                                 prepended("", "; auto_prepend_file = /etc/x.php\nauto_prepend_file =\n")),
    "the client's hash": (keyed("if (password_verify($_POST['p'], $_POST['h'])) { $_SESSION['uid'] = 1; }\n"),
                          keyed("$u = find($_POST['n']);\nif (password_verify($_POST['p'], $u['h'])) { $_SESSION['uid'] = 1; }\n")),
    "a hash of the password": (keyed("$h = password_hash($_POST['p'], PASSWORD_DEFAULT);\n" + HASHED.replace("$hash", "$h")),
                               keyed("$h = getenv('H');\n" + HASHED.replace("$hash", "$h"))),
    "a hash that a helper takes from the request": (
        keyed("function g($k) { return $_POST[$k]; }\n" + HASHED.replace("$hash", "g('h')")),
        keyed("function g($k) { global $db; return $db->find($k); }\n" + HASHED.replace("$hash", "g('h')"))),
    "a hash handed to a function": (
        keyed("function s($p, $h) { if (password_verify($p, $h)) { $_SESSION['uid'] = 1; } }\ns($_POST['p'], $_POST['h']);\n"),
        keyed("function s($p, $h) { if (password_verify($p, $h)) { $_SESSION['uid'] = 1; } }\ns($_POST['p'], load_hash());\n")),
    "a password in the code": (keyed("if (password_verify('guest', $hash)) { $_SESSION['uid'] = 1; }\n"),
                               keyed(HASHED)),
    "a shutdown function": (before("function w() { mysql_query('delete from t'); }\nregister_shutdown_function('w');\n"),
                            before("register_shutdown_function('session_write_close');\n")),
    "an output callback": (before("function o($b) { return file_get_contents('x'); }\nob_start('o');\n"),
                           before("ob_start('ob_gzhandler');\n")),
    "an error handler": (before("require 'h.php';\nset_error_handler(['H', 'on']);\n",
                                h="class H { static function on() { mysql_query('delete from t'); } }\n"),
                         before("function on($n, $s) { throw new ErrorException($s); }\nset_error_handler('on');\n")),
    "an autoloader": (before("spl_autoload_register(function ($c) { mysql_query('delete from t'); });\n"),
                      before("spl_autoload_register(function ($c) { require 'classes/' . $c . '.php'; });\n")),
    "a return before the check": (with_auth("if (defined('CLI')) return;\n" + TEST),
                                  with_auth(TEST + "return;\n")),
}


@pytest.mark.parametrize("name", TWINS)
def test_twins(tmp_path, name):
    open_page, sound = TWINS[name]
    assert state(scan(tmp_path / "a", open_page)) != "protected"
    result = scan(tmp_path / "b", sound)
    assert state(result) == "protected", why(result)


@pytest.mark.parametrize("files", [
    {"p.php": "<?php\n$cfg = require 'config.php';\n" + CHECKED, "config.php": "<?php\nreturn ['a' => 1];\n"},
    {"p.php": "<?php\nrequire 'f.php';\n$t = title();\n" + CHECKED,
     "f.php": "<?php\nfunction title() { if (defined('T')) { return T; } return 'x'; }\n"},
])
def test_a_return_of_a_value_hides_no_check(tmp_path, files):
    result = scan(tmp_path, files)
    assert state(result) == "protected", why(result)


@pytest.mark.parametrize("condition, helper", [
    ("$h['Authorization'] !== 'Bearer ' . getenv('T')", "json_error(401, 'no');"),
    ("!$user", "redirect('login.php');"),
])
def test_a_check_that_leaves_through_a_helper(tmp_path, condition, helper):
    functions = ("<?php\nfunction json_error($c, $m) { http_response_code($c); echo $m; exit; }\n"
                 "function redirect($u) { header('Location: ' . $u); exit; }\n")
    work = "mysql_query('delete from t');\n"
    checked = scan(tmp_path / "a", {**page(f"require 'f.php';\nif ({condition}) {helper}\n" + work), "f.php": functions})
    assert state(checked) == "unknown", why(checked)
    plain = scan(tmp_path / "b", {**page("require 'f.php';\nif (isset($_GET['a'])) { echo 'x'; }\n" + work),
                                  "f.php": functions})
    assert state(plain) == "unprotected", why(plain)


def test_a_password_that_decides_what_runs(tmp_path):
    body = "if (isset($_POST['pw']) && password_verify($_POST['pw'], getenv('H'))) { mysql_query('delete from t'); }\n"
    assert state(scan(tmp_path, page(body))) == "unknown"


@pytest.mark.parametrize("files, listed", [
    ({"index.php": "<?php require 'app.php';\nrun();", "app.php": "<?php function run() { mysql_query('delete from t'); }"},
     ["/index.php"]),
    ({"purge.php": "<?php require 'db.php';\nmysql_query('delete from logs');"}, ["/purge.php"]),
    ({"api.php": "<?php unlink(json_decode(file_get_contents('php://input'))->f);"}, ["/api.php"]),
    ({"f.php": "<?php unlink(filter_input(INPUT_GET, 'f'));"}, ["/f.php"]),
    ({"index.php": "<?php require 'dash.php';", "dash.php": "<?php echo $_SESSION['x'];"}, ["/index.php"]),
    # only definitions and settings
    ({"User.php": "<?php require_once 'Model.php';\nclass User extends Model {}", "Model.php": "<?php class Model {}",
      "config.php": "<?php return ['k' => getenv('K')];", "boot.php": "<?php require 'config.php';",
      "lib.php": "<?php require 'vendor/autoload.php';\nfunction f() {}"}, []),
])
def test_pages_that_only_act(tmp_path, files, listed):
    assert sorted(r.path for r in scan(tmp_path, files, login=False).routes) == listed


def test_the_note_counts_what_is_not_judged(tmp_path):
    result = scan(tmp_path, {"public/old.php": "<?php require '../bootstrap/app.php';\nmysql_query('delete from t');",
                             "a.php": "<?php function f() { include 'views/x.html'; }"}, login=False)
    note = next(n for n in result.notes if n.startswith("Login of plain PHP pages"))
    assert "(0):" in note and "Symfony are not judged (1): public/old.php" in note
    assert "another extension" in note and "a.php:1" in note


def test_a_finding_of_an_included_file_is_reached(tmp_path):
    result = scan(tmp_path, {**page("echo 'x';\nrequire 'i.php';\n"), "i.php": "<?php echo $_GET['a'];\n"})
    assert [f for f in result.findings if f.check_id == "AUTH-001" and f.route.path == "/p.php"]


@pytest.mark.parametrize("body, expected", [
    ("if (!isset($_SESSION['lang'])) { $_SESSION['lang'] = 'en'; header('Location: i.php'); }\necho 'x';\n", []),
    ("if (!isset($_SESSION['uid'])) { header('Location: /'); }\nsession_write_close();\nexit;\n", []),
    ("if (empty($_SESSION['cart'])) { header('Location: /'); }\necho 'x';\n", [("medium", "REVIEW")]),
    ("$ok = true;\nif (!isset($_SESSION['uid'])) { header('Location: /'); $ok = false; }\nif ($ok) { echo 'x'; }\n",
     [("medium", "REVIEW")]),
])
def test_authz_004_is_certain_only_for_a_login(tmp_path, body, expected):
    found = scan(tmp_path, page("session_start();\n" + body)).findings
    assert [(f.severity, f.confidence) for f in found if f.check_id == "PHP-AUTHZ-004"] == expected


def test_authz_004_of_an_included_check(tmp_path):
    files = {"p.php": "<?php\nrequire 'auth.php';\n" + BODY,
             "auth.php": "<?php\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); }\n"}
    (found,) = [f for f in scan(tmp_path, files).findings if f.check_id == "PHP-AUTHZ-004"]
    assert (found.severity, found.confidence, found.file) == ("high", None, "auth.php")


# ------------------------------------------------------------ round 2: only what is known to be harmless

DIE_M = "if (!isset($_GET['id'])) "
CONF = "require 'c.php';\n"


def helper(body, call="fail(['e' => 'x']);"):
    """A page whose helper says something before the check."""
    return before(CONF + "function fail($m) { " + body + " }\n" + DIE_M + call + "\n", c="$conf = ['key' => 'k'];\n")


SOUND_HELPER = helper("exit(json_encode($m));")

ONLY_HARMLESS = {
    # 1: every place that can set a printed value
    "an element added": (helper("$m['c'] = $GLOBALS['conf']; exit(json_encode($m));"),
                         helper("$m['c'] = 'no id'; exit(json_encode($m));")),
    "a push": (helper("global $conf; $m[] = $conf['key']; exit(implode(',', $m));"),
               helper("$m[] = 'no'; exit(implode(',', $m));")),
    "a list target": (helper("global $conf; list($m) = array_values($conf); exit($m);"), SOUND_HELPER),
    "a foreach target": (helper("global $conf; foreach ($conf as $m) {} exit($m);"), SOUND_HELPER),
    "taken by reference": (helper("global $conf; $m = &$conf['key']; exit($m);"), SOUND_HELPER),
    "declared global": (helper("global $m; exit($m);"), SOUND_HELPER),
    "a reference parameter adds": (helper("add($m); exit(json_encode($m)); } function add(&$a) { $a['k'] = getenv('K');"),
                                   helper("add($m); exit(json_encode($m)); } function add($a) { return $a;")),
    "a closure by reference": (helper("$f = function () use (&$m) { $m = getenv('K'); }; $f(); exit($m);"),
                               SOUND_HELPER),
    "a variable variable": (helper("foreach ($GLOBALS['conf'] as $k => $v) $$k = $v; exit($m);"), SOUND_HELPER),
    "extract in the helper": (helper("extract($GLOBALS['conf']); exit($m);"), SOUND_HELPER),
    # 2: the same for headers
    "a header query with an added element": (
        before(CONF + "$q = ['r' => 'code'];\n$q['s'] = $conf['key'];\nif (isset($_GET['c'])) { header('Location: https://x.example/?' . http_build_query($q)); exit; }\n", c="$conf = ['key' => 'k'];\n"),
        before("$q = ['r' => 'code'];\n$q['s'] = 'y';\nif (isset($_GET['c'])) { header('Location: https://x.example/?' . http_build_query($q)); exit; }\n")),
    "a header variable from a loop": (before(CONF + "$u = '';\nforeach ($conf as $u) { header('X-A: ' . $u); }\n", c="$conf = ['key' => 'k'];\n"),
                                      before("$u = 'a';\nheader('X-A: ' . $u);\n")),
    "a header constant of a secret": (before("define('KEY', getenv('K'));\nheader('X-K: ' . KEY);\n"),
                                      before("define('KEY', 'v1');\nheader('X-K: ' . KEY);\n")),
    # 8: a call or constructor that is not known harmless, with a client value
    "a database opened with the client's text": (before("$q = new PDO($_GET['d']);\n"), before("$q = new PDO('sqlite:x.db');\n")),
    "a file asked for by the client": (before("if (file_exists($_GET['p'])) { $z = 1; }\n"),
                                       before("if (file_exists('maintenance.flag')) { $z = 1; }\n")),
    "a setting of the client": (before("ini_set('include_path', $_GET['p']);\n"), before("ini_set('display_errors', '0');\n")),
    "a class the client names": (before("$x = class_exists($_GET['c']);\n"), before("$x = class_exists('PDO');\n")),
    # 10: getCode() and ->error of a database object or a caught exception only
    "getCode of an object of its own": (
        before(CONF + "class I { function __construct(private $c) {} function getCode() { return $this->c; } }\n$i = new I($conf['key']);\nif (isset($_GET['i'])) die($i->getCode());\n", c="$conf = ['key' => 'k'];\n"),
        before("try { $db = new PDO('sqlite:x'); } catch (PDOException $e) { die('down ' . $e->getCode()); }\n")),
    "an error property of an array": (
        before(CONF + "$o = (object) ['error' => $conf['key']];\nif (isset($_GET['i'])) die($o->error);\n", c="$conf = ['key' => 'k'];\n"),
        before("$o = new mysqli('h');\nif ($o->connect_error) die($o->connect_error);\n")),
    "a thrown secret that is caught": (
        before(CONF + "try { throw new Exception($conf['key']); } catch (Exception $e) { die($e->getMessage()); }\n", c="$conf = ['key' => 'k'];\n"),
        before("try { throw new Exception('closed'); } catch (Exception $e) { die($e->getMessage()); }\n")),
    # 3: global $$k
    "global variable variables": (
        keyed("function regs() { foreach ($_REQUEST as $k => $v) { global $$k; $$k = $v; } }\nregs();\n"),
        keyed("function regs() { foreach ($_REQUEST as $k => $v) { $$k = $v; } }\nregs();\n" + HASHED)),
    # 7: a session handler of its own
    "a session handler": (keyed("session_set_save_handler(new H);\n"), keyed("session_set_cookie_params(0);\n" + HASHED)),
    "a session handler in a setting": (keyed("ini_set('session.save_handler', 'user');\n"),
                                       keyed("ini_set('session.cookie_httponly', '1');\n" + HASHED)),
    # 11: a function named by something that is not a constant
    "a name joined with .=": (keyed("$f = 'session_';\n$f .= 'decode';\n$f($_POST['s']);\n"),
                              keyed("$f = 'trim';\n$f($_POST['s']);\n" + HASHED)),
    "a name from sprintf": (keyed("$f = sprintf('session_%s', 'decode');\n$f($_POST['s']);\n"),
                            keyed("$f = fn($x) => $x;\n$f($_POST['s']);\n" + HASHED)),
    "a name from match": (keyed("$f = match ($_GET['m']) { 'a' => 'session_decode', default => 'trim' };\n$f($_POST['s']);\n"),
                          keyed("$f = match ($_GET['m']) { 'a' => 'ltrim', default => 'trim' };\n$f($_POST['s']);\n" + HASHED)),
    "a name from the client": (keyed("echo call_user_func($_GET['f'], 'x');\n"),
                               keyed("$do = ['a' => 'trim', 'b' => 'ltrim'];\necho call_user_func($do[$_GET['f']], 'x');\n" + HASHED)),
    "a name with a prefix": (keyed("$fn = 'session_' . $_GET['op'];\n$fn('x');\n"),
                             keyed("$fn = 'do_' . $_GET['op'];\n$fn('x');\n" + HASHED)),
}


@pytest.mark.parametrize("name", ONLY_HARMLESS)
def test_only_what_is_known_to_be_harmless(tmp_path, name):
    open_page, sound = ONLY_HARMLESS[name]
    assert state(scan(tmp_path / "a", open_page)) != "protected"
    result = scan(tmp_path / "b", sound)
    assert state(result) == "protected", why(result)


@pytest.mark.parametrize("loader", [
    "$d = $_GET['d'];\nspl_autoload_register(function ($c) use ($d) { require $d . $c . '.php'; });\n",
    "function pick($c) { return $_GET['d'] . $c; }\nspl_autoload_register(function ($c) { require pick($c); });\n",
    "spl_autoload_register(function ($c) { require $_GET['d'] . $c . '.php'; });\n",
])
def test_a_class_loader_takes_no_folder_from_outside(tmp_path, loader):
    assert state(scan(tmp_path, before(loader))) != "protected"


# 4: a check that is not one of the proofs is never "unprotected"
MAYBE_CHECKS = {
    "return in main": "function main() { if (!isset($_SESSION['uid'])) { header('Location: login.php'); return; } mysql_query('delete from t'); }\nmain();\n",
    "return false to a test": "function need() { if (!isset($_SESSION['uid'])) { header('Location: login.php'); return false; } return true; }\nif (need()) { mysql_query('delete from t'); }\n",
    "a flag in the branch": "$ok = 1;\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); $ok = 0; }\nif ($ok) { mysql_query('delete from t'); }\n",
    "a password wraps the page": "if ($_POST['password'] == $conf['key']) { mysql_query('delete from t'); }\n",
    "md5 of a password": "$pass = 'x';\nif (isset($_POST['pw']) && md5($_POST['pw']) == $pass) { mysql_query('delete from t'); }\n",
    "a constant": "if (($_POST['pw'] ?? '') === ADMIN_PASS) { mysql_query('delete from t'); }\n",
    "a word that is a secret": "if ($_GET['k'] == 's3cr3t-9f') { mysql_query('delete from t'); }\n",
    "a token looked up": "$q = $db->prepare('select * from u where tok=?'); $q->execute([$_COOKIE['tok']]); $u = $q->fetch();\nif ($u) { mysql_query('delete from t'); }\n",
    "a key looked up": "$q = $db->prepare('select 1 from k where k=?'); $q->execute([$_GET['key']]);\nif ($q->fetch()) { mysql_query('delete from t'); }\n",
    "the session id": "$q = $db->prepare('select * from s where id=?'); $q->execute([session_id()]);\nif ($q->fetch()) { mysql_query('delete from t'); }\n",
    "a request header": "$q = $db->prepare('select * from u where t=?'); $q->execute([$_SERVER['HTTP_X_API_KEY']]);\nif ($q->fetch()) { mysql_query('delete from t'); }\n",
    "all headers": "$h = getallheaders();\nif (($h['X-Key'] ?? '') === $conf['key']) { mysql_query('delete from t'); }\n",
    "a filtered session cookie": "$rows = $db->query(\"select * from n where session_id = '\" . $sid . \"'\");\nforeach ($rows as $r) { mysql_query('delete from t'); }\n",
    "a helper compares": "function ok($k) { return $k === getenv('K'); }\nif (ok($_GET['x'])) { mysql_query('delete from t'); }\n",
}


@pytest.mark.parametrize("name", MAYBE_CHECKS)
def test_never_unprotected_where_a_check_may_be(tmp_path, name):
    result = scan(tmp_path, page(MAYBE_CHECKS[name]))
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("body", [
    "if (isset($_GET['id']) && $_GET['action'] == 'delete') { mysql_query('delete from t where id=' . (int) $_GET['id']); }\n",
    "session_start();\n$_SESSION['seen'] = 1;\necho htmlspecialchars($_SESSION['seen']), $_SERVER['REQUEST_URI'];\n",
    "if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['password'])) { echo 'thanks'; }\n",
])
def test_an_open_page_stays_unprotected(tmp_path, body):
    result = scan(tmp_path, page(body))
    assert state(result) == "unprotected", why(result)


# 5: certain only when nothing else looks at the session
@pytest.mark.parametrize("files", [
    {"auth.php": "<?php\n@IGNORED", "p.php": "<?php\nrequire 'auth.php';\nif (isset($_SESSION['uid'])) {\n" + BODY + "}\n"},
    {"auth.php": "<?php\n@IGNORED", "p.php": "<?php\nrequire 'auth.php';\nif (empty($_SESSION['uid'])) exit;\n" + BODY},
    {"p.php": "<?php\n$in = isset($_SESSION['uid']);\n@IGNOREDif ($in) { echo 'x'; }\n"},
    {"p.php": "<?php\n@IGNOREDinclude 'tpl.php';\n", "tpl.php": "<?php if (isset($_SESSION['uid'])): ?><b>x</b><?php endif; ?>"},
])
def test_authz_004_is_review_when_the_session_is_read_elsewhere(tmp_path, files):
    ignored = "if (!isset($_SESSION['uid'])) { header('Location: login.php'); }\n"
    found = scan(tmp_path, {k: v.replace("@IGNORED", ignored) for k, v in files.items()}).findings
    assert [f.confidence for f in found if f.check_id == "PHP-AUTHZ-004"] == ["REVIEW"]


# 6 and 12: no file makes the question long
def chain(n):
    return "$h0 = 'a';\n" + "".join(f"$h{i + 1} = $h{i} . $h{i};\n" for i in range(n)) \
        + f"if (password_verify($_POST['p'], $h{n})) {{ $_SESSION['uid'] = 1; }}\n"


SLOW = {
    "a chain of doubles": keyed(chain(30)),
    "variables that name each other": keyed("".join(
        f"$v{i} = " + " . ".join(f"$v{j}" for j in range(12) if j != i) + ";\n" for i in range(12))
        + "if (password_verify($_POST['p'], $v0)) { $_SESSION['uid'] = 1; }\n"),
    "many headers": page("session_start();\n$u = 'a';\n" + "header('X: ' . $u);\n" * 1500 + TEST),
    "many calls of a long helper": page("session_start();\nfunction big($x) {\n" + "$a = $x;\n" * 2000 + "}\n"
                                        + "".join(f"big({i});\n" for i in range(1000)) + TEST),
}


@pytest.mark.parametrize("name", SLOW)
def test_no_question_takes_long(tmp_path, name):
    started = time.monotonic()
    result = scan(tmp_path, SLOW[name])
    assert time.monotonic() - started < 20
    assert state(result) == ("unknown" if name.startswith("variables") else "protected")


# 9 and 10: pages that only run something
@pytest.mark.parametrize("text", [
    "<?php\n$o = `mysqldump app > x.sql`;\n", "<?php\ndefine('V', shell_exec('git pull'));\n", "<?php\n`ls`;\n",
    "<?php\nreturn shell_exec('id');\n", "<?php\ndefine('V', new Job);\n", "<?php\ndefine('V', unlink('x'));\n",
])
def test_a_file_that_only_runs_something_is_a_page(tmp_path, text):
    assert [r.path for r in scan(tmp_path, {"x.php": text}, login=False).routes] == ["/x.php"]


def test_a_file_of_settings_is_no_page(tmp_path):
    files = {"x.php": "<?php\ndefine('ROOT', realpath(__DIR__));\n$a = ['b' => 'x'];\n"}
    assert not scan(tmp_path, files, login=False).routes


# the table of what may stand before a check: every kind of the grammar is in it, or is looked at by name, or is unknown
def test_every_kind_of_code_is_placed():
    import tree_sitter_php
    from tree_sitter import Language
    from checks.php import harmless
    grammar = Language(tree_sitter_php.language_php())
    named = {grammar.node_kind_for_id(i) for i in range(grammar.node_kind_count) if grammar.node_kind_is_named(i)}
    placed = harmless.INERT | harmless.LOOKED_AT
    assert not harmless.INERT & harmless.LOOKED_AT
    assert named - placed == {"sentinel_error", "goto_statement", "named_label_statement", "yield_expression",
                              "shell_command_expression", "operation"} - placed


@pytest.mark.parametrize("call", [
    "mail('a@b.example', 's', 'b');", "file_put_contents('x', 'y');", "unlink('x');", "system('ls');",
    "$x = unserialize($s);", "array_map('f', []);", "mysql_query('delete from t');", "eval('1;');",
    "ob_end_flush();", "printf('%s', 1);", "readfile('x');", "curl_exec($c);", "fwrite($h, 'x');", "usleep(1);",
])
def test_a_call_that_is_not_in_the_table_is_never_protected(tmp_path, call):
    assert state(scan(tmp_path, before(call + "\n"))) == "unknown"


# ------------------------------------------------------------ round 3: what surely comes from the client, and what may

LIB = ("<?php\nsession_start();\nfunction login($n, $p) {\n    global $pdo;\n    $u = find($n);\n"
       "    if (!$u || !password_verify($p, $u['hash'])) return false;\n    $_SESSION['uid'] = $u['id'];\n"
       "    return true;\n}\n")
FORM = "<?php\nrequire 'lib.php';\nif (login($_POST['n'], $_POST['p'])) { header('Location: p.php'); exit; }\n"


def signed_in(extra="", lib=LIB):
    """A sound page whose key is written by a function that a login form calls, and a third file."""
    return {**page(CHECKED), "lib.php": lib, "form.php": FORM,
            "x.php": "<?php\nrequire 'lib.php';\n" + extra + "\necho 1;\n"}


def by_hash(before_, row="$u"):
    """A login whose stored hash is what `before_` leaves in `$u`."""
    return keyed(before_ + f"if (password_verify($_POST['p'], {row}['hash'])) {{ $_SESSION['uid'] = 1; }}\n")


def printed(code, **files):
    """A page that runs `code`, which may send a header, and then has a sound check."""
    return before("require 'db.php';\n" + code, **files)


HOLDER = "class D { public $h = 'l'; function go() { $q = new PDO('mysql:host=' . $this->h); } }\n"

ROUND3 = {
    # 1: the password surely comes from the client, at every call and on every way
    "a login called with words": (signed_in("login('demo', 'demo');"), signed_in("login('demo', $_POST['p']);")),
    "called with a constant": (signed_in("define('DP', 'demo'); login('demo', DP);"),
                               signed_in("$p = trim($_POST['p']); login('demo', $p);")),
    "called with a setting": (signed_in("$c = ['p' => 'demo']; login('demo', $c['p']);"),
                              signed_in("$p = $_POST['p'] ?? ''; login('demo', (string) $p);")),
    "called with a row": (signed_in("$u = find(1); login($u['name'], $u['plain']);"),
                          signed_in("login(find(1), filter_input(INPUT_POST, 'p'));")),
    "a default password": (signed_in("login('demo');", LIB.replace("$n, $p", "$n, $p = 'demo'")),
                           signed_in("", LIB.replace("$n, $p", "$n, $p = ''"))),
    "a password from a loop": (keyed("foreach (['a', 'b'] as $p) { " + HASHED.replace("$_POST['p']", "$p") + "}\n"),
                               keyed("foreach ([1] as $i) { " + HASHED + "}\n")),
    "a password of the environment": (keyed(HASHED.replace("$_POST['p']", "getenv('DEMO')")),
                                      keyed(HASHED.replace("$_POST['p']", "$_SERVER['PHP_AUTH_PW']"))),
    "a password that is replaced": (keyed("$p = $_POST['p'];\nif ($_GET['demo']) $p = 'demo';\n" + HASHED.replace("$_POST['p']", "$p")),
                                    keyed("$p = $_POST['p'];\n$p = trim($p);\n" + HASHED.replace("$_POST['p']", "$p"))),
    "a password set by the includer": (
        {**keyed("require 'try.php';\n"), "try.php": "<?php\nif (!isset($p)) { $p = $_POST['p']; }\n" + HASHED.replace("$_POST['p']", "$p"),
         "demo.php": "<?php\n$p = 'demo';\nrequire 'try.php';\n"},
        {**keyed("require 'try.php';\n"), "try.php": "<?php\n$p = $_POST['p'];\n" + HASHED.replace("$_POST['p']", "$p")}),
    "a request that the program fills": (keyed("$_POST['p'] = 'demo';\n" + HASHED),
                                         keyed("$_POST['n'] = trim($_POST['n']);\n" + HASHED)),
    "called by name": (signed_in("call_user_func('login', 'demo', 'demo');"), signed_in("$t = 'Please login';")),
    "a request that the program changes": (keyed("$_POST = array_merge(['p' => 'x'], $_POST);\n" + HASHED),
                                           keyed("$_POST = array_map('trim', $_POST);\n$_POST['p'] = trim($_POST['p']);\n" + HASHED)),
    "a character set": (keyed("$p = $_POST['p'];\n$p[0] = 'x';\n" + HASHED.replace("$_POST['p']", "$p")),
                        keyed("$p = $_POST['p'];\nif (!$p) { echo 'x'; }\n" + HASHED.replace("$_POST['p']", "$p"))),
    "a name joined": (signed_in("$f = 'log' . 'in'; $f('demo', 'demo');"), signed_in("$f = 'str' . 'len'; $f('demo');")),
    "a copy by a method": (by_hash("$u = (new ArrayObject($_POST))->getArrayCopy();\n"),
                           by_hash("$u = (new ArrayObject(find(1)))->getArrayCopy();\n")),
    "password_verify with names": (
        keyed("if (password_verify(hash: $_POST['p'], password: $_POST['x'])) { $_SESSION['uid'] = 1; }\n"),
        keyed(HASHED)),
    # 2: what may come from the client reaches no call that sets up or looks up
    "a value from another file": (
        printed("$name = $_GET['db'];\nrequire 'c.php';\n", c="mysqli_select_db($db, $name);\n"),
        printed("$name = 'shop';\nrequire 'c.php';\n", c="mysqli_select_db($db, $name);\n")),
    "a global from another file": (
        printed("$name = $_GET['db'];\nrequire 'g.php';\nconn();\n", g="function conn() { global $name; $q = new PDO('mysql:host=' . $name); }\n"),
        printed("$name = 'db';\nrequire 'g.php';\nconn();\n", g="function conn() { global $name; $q = new PDO('mysql:host=' . $name); }\n")),
    "a constant of the client": (before("define('H', $_GET['h']);\n$q = new PDO('mysql:host=' . H);\n"),
                                 before("define('H', 'db');\n$q = new PDO('mysql:host=' . H);\n")),
    "a key and a value from another file": (
        printed("$k = $_GET['k'];\n$v = $_GET['v'];\nrequire 'c.php';\n", c="ini_set($k, $v);\n"),
        printed("$k = 'display_errors';\n$v = '0';\nrequire 'c.php';\n", c="ini_set($k, $v);\n")),
    "through basename": (before("$q = new PDO('mysql:host=' . basename($_GET['h']));\n"),
                         before("$q = new PDO('mysql:host=' . basename(__DIR__));\n")),
    "through max": (before("ini_set('memory_limit', max($_GET['m'], 1));\n"), before("ini_set('memory_limit', max(64, 1));\n")),
    "through the session": (before("$_SESSION['h'] = $_GET['h'];\n$q = new PDO('mysql:host=' . $_SESSION['h']);\n"),
                            before("$q = new PDO('mysql:host=db');\n")),
    "a property set from another file": (
        printed("require 'D.php';\nrequire 's.php';\n(new D)->go();\n", D=HOLDER, s="function fill(D $d) { $d->h = $_GET['h']; }\n"),
        printed("require 'D.php';\nrequire 's.php';\n(new D)->go();\n", D=HOLDER, s="function fill(D $d) { $d->h = 'db'; }\n")),
    "a static property": (before("require 'c.php';\nC::$h = $_GET['h'];\n$q = new PDO('mysql:host=' . C::$h);\n", c="class C { static $h = 'l'; }\n"),
                          before("require 'c.php';\n$q = new PDO('mysql:host=' . C::$h);\n", c="class C { static $h = 'l'; }\n")),
    # 3: a hash that may come from the client
    "array_intersect_key": (by_hash("$u = array_intersect_key($_POST, ['hash' => 1]);\n"),
                            by_hash("$u = array_intersect_key(find(1), ['hash' => 1]);\n")),
    "array_replace": (by_hash("$u = array_replace(find(1), $_POST);\n"), by_hash("$u = array_replace(find(1), ['a' => 1]);\n")),
    "filter_var_array": (by_hash("$u = filter_var_array($_POST);\n"),
                         by_hash("$r = mysqli_query($c, 'select * from u where n=' . $_POST['n']);\n$u = mysqli_fetch_assoc($r);\n")),
    "the raw body": (by_hash("$u = json_decode(stream_get_contents(fopen('php://input', 'r')), true);\n"),
                     by_hash("$u = json_decode(file_get_contents('users.json'), true);\n")),
    "a hash from the session": (by_hash("$u = $_SESSION['pending'];\n"), by_hash("$u = find($_SESSION['pending']);\n")),
    "an object of the client": (keyed("$u = new ArrayObject($_POST);\n" + HASHED.replace("$hash", "$u['hash']")),
                                keyed("$u = new ArrayObject(find(1));\n" + HASHED.replace("$hash", "$u['hash']"))),
    # 4: a header that may send a variable of a function
    "a file included by a function": (
        printed("require 'c.php';\nfunction show($title) { include 'v.php'; }\n$title = 'x';\nif (isset($_GET['a'])) show($conf['key']);\n",
                c=CFG[6:], v="header('X-Title: ' . $title);\n"),
        printed("$title = 'x';\ninclude 'v.php';\n", v="header('X-Title: ' . $title);\n")),
    "a local of that function": (
        printed("function show() { global $conf; $t = $conf['key']; include 'v.php'; }\nif (isset($_GET['a'])) show();\n",
                v="header('X-Title: ' . $t);\n"),
        printed("function show() { $t = 'a'; include 'v.php'; }\nif (isset($_GET['a'])) show();\n", v="header('X-Title: ' . $t);\n")),
    "a list into the request": (printed("require 'c.php';\n[$_GET['z']] = [$conf['key']];\nheader('X-Z: ' . $_GET['z']);\n", c=CFG[6:]),
                                printed("[$a] = ['x'];\nheader('X-Z: ' . $_GET['z']);\n")),
    "a loop into the request": (printed("require 'c.php';\nforeach ($conf as $_GET['z']) {}\nheader('X-Z: ' . $_GET['z']);\n", c=CFG[6:]),
                                printed("foreach ($_GET as $v) {}\nheader('X-Z: ' . $_GET['z']);\n")),
    "a reference to the request": (printed("require 'c.php';\n$g = &$_GET;\n$g['z'] = $conf['key'];\nheader('X-Z: ' . $_GET['z']);\n", c=CFG[6:]),
                                   printed("$g = $_GET;\nheader('X-Z: ' . $_GET['z']);\n")),
    "the request by reference": (
        printed("require 'c.php';\nfunction put(&$a) { global $conf; $a['z'] = $conf['key']; }\nput($_GET);\nheader('X-Z: ' . $_GET['z']);\n", c=CFG[6:]),
        printed("function put($a) { return 1; }\nput($_GET);\nheader('X-Z: ' . $_GET['z']);\n")),
    # 5: code that runs unseen
    "a default that is made": (before("class H { function __construct() { echo 'x'; } }\nfunction f($a = new H) {}\nf();\n"),
                               before("class H { function __construct() { $this->a = 1; } }\nfunction f($a = new H) {}\nf();\n")),
    "a constant that is made": (before("class H { function __construct() { echo 'x'; } }\nconst Q = new H;\n"),
                                before("class H {}\nconst Q = new H;\nconst R = [1, 2];\n")),
    "an exception that carries a secret": (
        printed("require 'c.php';\nclass E extends Exception { function __construct() { $this->message = getenv('K'); } }\ntry { if (isset($_GET['a'])) throw new E(); } catch (E $e) { die($e->getMessage()); }\n", c=CFG[6:]),
        printed("class A { function __construct() { $this->name = 'a'; } }\ntry { if (isset($_GET['a'])) throw new RuntimeException('closed'); } catch (RuntimeException $e) { die($e->getMessage()); }\n")),
}


@pytest.mark.parametrize("name", ROUND3)
def test_round_3(tmp_path, name):
    open_page, sound = ROUND3[name]
    assert state(scan(tmp_path / "a", open_page)) != "protected"
    result = scan(tmp_path / "b", sound)
    assert state(result) == "protected", why(result)


# (the code before `probe(...)`, whether its argument may come from the client, whether it surely does)
ASKED = {
    "a field": ("probe($_POST['p']);", True, True),
    "a query field": ("probe($_GET['p']);", True, True),
    "basic auth": ("probe($_SERVER['PHP_AUTH_PW']);", True, True),
    "filter_input": ("probe(filter_input(INPUT_POST, 'p'));", True, True),
    "trim, a cast and a default": ("$p = trim($_POST['p'] ?? ''); probe((string) $p);", True, True),
    "through a parameter": ("function f($x) { probe($x); }\nf($_POST['p']);", True, True),
    "a word": ("probe('demo');", False, False),
    "a setting": ("probe(getenv('DEMO'));", False, False),
    "a row": ("$u = find(1); probe($u['pw']);", False, False),
    "a default word": ("probe($_POST['p'] ?? 'demo');", True, False),
    "one of two ways": ("$p = 'demo'; if ($x) $p = $_POST['p']; probe($p);", True, False),
    "one of two calls": ("function f($x) { probe($x); }\nf($_POST['p']);\nf('demo');", True, False),
    "never called": ("function f($x) { probe($x); }", True, False),
    "a changed value": ("probe(substr($_POST['p'], 0, 0));", True, False),
    "a filter with a default": ("probe(filter_input(INPUT_POST, 'p', FILTER_DEFAULT, ['options' => ['default' => 'x']]));", True, False),
    "the whole request": ("probe($_POST);", True, False),
    "another key of the server": ("probe($_SERVER['DOCUMENT_ROOT']);", False, False),
    "a field the program sets": ("$_POST['p'] = 'demo'; probe($_POST['p']);", True, False),
    "pure functions": ("probe(mb_strtolower($_GET['h']));", True, False),
    "a list of settings": ("probe(array_replace(['a' => 1], $_POST));", True, False),
    "parse_url": ("probe(parse_url($_GET['u'], PHP_URL_HOST));", True, False),
    "a database row": ("$r = mysqli_query($c, 'select 1 from t where n=' . $_GET['n']); probe(mysqli_fetch_assoc($r));", False, False),
    "a constant": ("define('H', $_GET['h']); probe(H);", True, False),
    "a constant of the program": ("define('H', 'x'); probe(H . PHP_EOL);", False, False),
    "the session": ("probe($_SESSION['h']);", True, False),
    "a property from outside": ("$o = new stdClass; $o->h = $_GET['h']; probe($o->h);", True, False),
    "an object made from the request": ("probe(new ArrayObject($_POST));", True, False),
    "the body": ("probe(stream_get_contents(fopen('php://input', 'r')));", True, False),
    "a header by name": ("probe(getenv('HTTP_X_HASH'));", True, False),
    "a method of unread code": ("probe($db->find($_GET['n']));", False, False),
}


def asked(tmp_path, code):
    from checks.php.parse import _preorder, node_text
    from checks.php.project import build
    from checks.php.session_writes import SessionWrites
    (tmp_path / "p.php").write_text("<?php\n" + code + "\nfunction probe($v) {}\n", encoding="utf-8")
    project = build(tmp_path)
    sent = SessionWrites(project).sent
    file = project.files["p.php"]
    for node, _ in _preorder(file.tree.root):
        if node.type == "function_call_expression" and node_text(file.tree, node.child_by_field_name("function")) == "probe":
            value = node.child_by_field_name("arguments").named_children[0].named_children[-1]
            return sent, file, project.scope_at(file, node), value
    raise AssertionError("no probe")


@pytest.mark.parametrize("name", ASKED)
def test_may_come_from_the_client(tmp_path, name):
    sent, file, scope, value = asked(tmp_path, ASKED[name][0])
    assert sent.by_client(file, scope, value) is ASKED[name][1]


@pytest.mark.parametrize("name", ASKED)
def test_surely_comes_from_the_client(tmp_path, name):
    sent, file, scope, value = asked(tmp_path, ASKED[name][0])
    assert sent.surely_sent(file, scope, value) is ASKED[name][2]


@pytest.mark.parametrize("body", [
    "if (getenv('REMOTE_USER') === 'bob') { mysql_query('delete from t'); }\n",
    "if (apache_getenv('REMOTE_USER')) { mysql_query('delete from t'); }\n",
    "if ($_ENV['REMOTE_USER']) { mysql_query('delete from t'); }\n",
    "if (@ldap_bind($c, $_POST['u'], $_POST['p'])) { mysql_query('delete from t'); }\n",
    "if (imap_open('{h}', $_POST['u'], $_POST['p'])) { mysql_query('delete from t'); }\n",
    "$keys = ['a1b2' => 1];\nif (isset($keys[$_GET['k']])) { mysql_query('delete from t'); }\n",
    "$keys = ['a1b2' => 1];\nif (!isset($keys[$_GET['k']])) exit;\nmysql_query('delete from t');\n",
    "$keys = ['a1b2' => 1];\n$who = $keys[$_GET['k']] ?? null;\nif ($who) { mysql_query('delete from t'); }\n",
    "$keys = ['a1b2' => 1];\nif ($keys[$_GET['k']]) { mysql_query('delete from t'); }\n",
])
def test_other_logins_are_never_unprotected(tmp_path, body):
    result = scan(tmp_path, page(body))
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("body", [
    "$h = getenv('DB_HOST');\nmysql_query('delete from t');\n",
    "$titles = ['a' => 'A'];\nif (isset($titles[$_GET['page']])) { echo $titles[$_GET['page']]; }\n",
    "if (isset($_GET['id'])) { mysql_query('delete from t'); }\n",
])
def test_no_other_login_leaves_a_page_open(tmp_path, body):
    result = scan(tmp_path, page(body))
    assert state(result) == "unprotected", why(result)


def test_authz_004_is_review_below_a_prepended_file(tmp_path):
    files = {**page("require 'db.php';\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); }\necho 'x';\n"),
             "pre.php": "<?php\n" + TEST, ".user.ini": "auto_prepend_file = pre.php\n"}
    assert [f.confidence for f in scan(tmp_path, files).findings if f.check_id == "PHP-AUTHZ-004"] == ["REVIEW"]


def test_the_reason_names_the_effect_first(tmp_path):
    result = scan(tmp_path, before("error_log('x');\n"))
    assert state(result) == "unknown" and why(result).startswith("error_log() at p.php:3 comes before"), why(result)


def test_property_hooks_are_named_as_not_followed(tmp_path):
    note = next(n for n in scan(tmp_path, page("echo 1;\n")).notes if n.startswith("Login of plain PHP pages"))
    assert "__isset, __unset, property hooks" in note


def test_a_long_chain_asked_many_times_ends(tmp_path):
    chain_ = "$h0 = 'a';\n" + "".join(f"$h{i} = $h{i - 1} . $h{i - 1};\n" for i in range(1, 31))
    site = page("session_start();\n" + chain_ + "function f($x) {}\n" + "f($h30);\n" * 800 + TEST)
    started = time.monotonic()
    result = scan(tmp_path, site)
    assert time.monotonic() - started < 10
    assert state(result) == "protected", why(result)


KEYED = "session_start();\nrequire 'db.php';\n"
ROW = "$u = $pdo->query('select 1')->fetch();\n"


def verified(code, more=None):
    """A page with a sound check, and another file that writes its key after the code given."""
    return {**page("session_start();\n" + TEST + "echo 'x';\n"), "x.php": "<?php\n" + KEYED + code, **(more or {})}


SENT_HASHES = {
    "an object filled by a method": verified(
        "require 'K.php';\n$k = new K;\n$k->load($_POST);\n"
        "if (password_verify($_POST['p'], $k->hash)) $_SESSION['uid'] = 1;\n",
        {"K.php": "<?php\nclass K {\n    public $hash;\n    function load($a) { foreach ($a as $x => $y) $this->$x = $y; }\n}\n"}),
    "a property of $this": verified(
        "require 'K.php';\n$k = new K;\n$k->load();\n"
        "if (password_verify($_POST['p'], $k->hash)) $_SESSION['uid'] = 1;\n",
        {"K.php": "<?php\nclass K {\n    public $hash;\n    function load() { $this->hash = $_POST['h']; }\n}\n"}),
    "preg_match": verified(
        "$raw = $_POST['h'];\npreg_match('/(.+)/', $raw, $m);\n"
        "if (password_verify($_POST['p'], $m[1])) $_SESSION['uid'] = 1;\n"),
    "a closure by reference": verified(
        "$h = '';\n$f = function () use (&$h) { $h = $_POST['h']; };\n$f();\n"
        "if (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n"),
    "a generator": verified(
        "function g() { yield $_POST['h']; }\nforeach (g() as $h) {\n"
        "    if (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n}\n"),
    "the password field is set by a computed name": verified(
        ROW + "${'_POST'}['p'] = 'demo';\nif (password_verify($_POST['p'], $u['hash'])) $_SESSION['uid'] = 1;\n"),
}


@pytest.mark.parametrize("name", SENT_HASHES)
def test_a_hash_from_the_client_is_no_login(tmp_path, name):
    result = scan(tmp_path, SENT_HASHES[name])
    assert state(result) != "protected", why(result)


@pytest.mark.parametrize("code", [
    ROW + "if (password_verify($_POST['p'], $u['hash'])) $_SESSION['uid'] = 1;\n",
    "$u = $pdo->query('select 1')->fetchObject();\nif (password_verify($_POST['p'], $u->hash)) $_SESSION['uid'] = 1;\n",
    ROW + "preg_match('/a/', 'abc', $m);\n$p = trim($_POST['p'] ?? '');\n"
          "if (password_verify($p, $u['hash'])) $_SESSION['uid'] = 1;\n",
])
def test_a_hash_from_the_database_is_a_login(tmp_path, code):
    result = scan(tmp_path, verified(code))
    assert state(result) == "protected", why(result)


LINKED = {
    "properties": lambda n: "".join(f"$o->v{i} = $o->v{i + 1};\n" for i in range(n))
    + "if (password_verify($_POST['p'], $o->v0)) $_SESSION['uid'] = 1;\n",
    "password variables": lambda n: ROW + f"$p{n} = $_POST['p'];\n"
    + "".join(f"$p{i} = $p{i + 1};\n" for i in reversed(range(n)))
    + "if (password_verify($p0, $u['hash'])) $_SESSION['uid'] = 1;\n",
    "constants": lambda n: "".join(f"define('C{i}', C{i + 1});\n" for i in range(n))
    + "if (password_verify($_POST['p'], C0)) $_SESSION['uid'] = 1;\n",
}


@pytest.mark.parametrize("name", LINKED)
@pytest.mark.parametrize("count", [300, 1000])
def test_a_long_chain_never_stops_the_scan(tmp_path, name, count):
    result = scan(tmp_path, verified(LINKED[name](count)))
    assert state(result) != "protected", why(result)


def test_code_too_deep_to_follow_makes_pages_unknown(tmp_path, monkeypatch):
    from checks.php import plain_login

    def deep(self, file):
        raise RecursionError

    monkeypatch.setattr(plain_login._Proof, "page", deep)
    result = scan(tmp_path, {"p.php": ADMIN, "q.php": ADMIN})
    assert {r.meta["auth"]["state"] for r in result.routes} == {"unknown"}
    assert "nested too deeply" in why(result)


FOUND = "$s = $pdo->prepare('select 1'); $s->execute([$_POST['name']]); $r = $s->fetch();\n"
USER = "<?php\nclass User {\n    public $id, $hash;\n    function __construct($i, $h) { $this->id = $i; $this->hash = $h; }\n}\n"
PROMOTED = "<?php\nclass User { function __construct(public $id, public $hash) {} }\n"
PASSED = "if (password_verify($_POST['p'], $u->hash)) $_SESSION['uid'] = $u->id;\n"
BY_REF = "$f = function ($n) use (&$h, $pdo) { %s };\n$f($_POST['h']);\nif (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n"


@pytest.mark.parametrize("code, user, expected", [
    (FOUND + "$u = new User($r['id'], $r['hash']);\n" + PASSED, USER, "protected"),
    (FOUND + "$u = new User($r['id'], $r['hash']);\n" + PASSED, PROMOTED, "protected"),
    ("$u = new User(1, $_POST['h']);\n" + PASSED, USER, "unknown"),
    ("$u = new User(1, $_POST['h']);\n" + PASSED, PROMOTED, "unknown"),
    ("$u = new User(h: $_POST['h'], i: 1);\n" + PASSED, USER, "unknown"),
    ("$a = [1, $_POST['h']]; $u = new User(...$a);\n" + PASSED, USER, "unknown"),
    ("$c = 'User'; $u = new $c(1, $_POST['h']);\n" + PASSED, USER, "unknown"),
    ("$u = make(User::class, $_POST);\n" + PASSED, USER, "unknown"),
    ("$u = new Admin(1, $_POST['h']);\n" + PASSED, USER + "class Admin extends User {}\n", "unknown"),
    ("$u = new Admin($_POST['h']);\n" + PASSED,
     USER + "class Admin extends User { function __construct($x) { parent::__construct(1, $x); } }\n", "unknown"),
    ("$u = User::make($_POST['h']);\n" + PASSED,
     USER.rstrip("}\n") + "}\n    static function make($x) { return new static(1, $x); }\n}\n", "unknown"),
    ("$u = new class(1, $_POST['h']) extends User {};\n" + PASSED, USER, "unknown"),
    (PASSED.replace("$u->", "load()->"), USER, "unknown"),                 # nothing is seen to make one
])
def test_a_class_that_is_given_its_hash(tmp_path, code, user, expected):
    result = scan(tmp_path, verified("require 'User.php';\n" + code, {"User.php": user}))
    assert state(result) == expected, why(result)


HONEST = FOUND + "$u = new User($r['id'], $r['hash']);\n"
MEMBER = """<?php
class User {
    public $id, $hash;
    function __construct($i, $h) { $this->id = $i; $this->hash = $h; }
    function login($p) { if (password_verify($p, $this->hash)) $_SESSION['uid'] = $this->id; }
    static function make($a) { return %s; }
}
"""


@pytest.mark.parametrize("code, made, expected", [
    ("", "null", "protected"),
    ("$u = unserialize($_COOKIE['u']);\n", "null", "unknown"),
    ("$u = User::make($_POST);\n", "(new ReflectionClass(static::class))->newInstanceArgs([1, $a['h']])", "unknown"),
    ("$u = User::make($_POST);\n", "(new ReflectionClass(__CLASS__))->newInstance(1, $a['h'])", "unknown"),
    ("call_user_func_array([$u, '__construct'], [1, $_POST['h']]);\n", "null", "unknown"),
    ("$f = [$u, '__construct']; $f(1, $_POST['h']);\n", "null", "unknown"),
    ("class_alias(get_class($u), 'Z'); $u = new Z(1, $_POST['h']);\n", "null", "unknown"),
])
def test_an_object_made_without_its_class_name(tmp_path, code, made, expected):
    code = "require 'User.php';\n" + HONEST + code + "$u->login($_POST['p']);\n"
    result = scan(tmp_path, verified(code, {"User.php": MEMBER % made}))
    assert state(result) == expected, why(result)


def test_a_file_with_only_a_promoted_constructor(tmp_path):
    more = {"User.php": "<?php\nclass User { function __construct(public $id, protected $hash) {} }\n",
            "Member.php": "<?php\nclass Member extends User {\n"
                          "    function check($p) { if (password_verify($p, $this->hash)) $_SESSION['uid'] = 1; }\n}\n"}
    code = "require 'User.php';\nrequire 'Member.php';\n%s$m->check($_POST['p']);\n"
    result = scan(tmp_path, verified(code % "$m = new Member(1, $_POST['h']);\n", more))
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("body, expected", [
    ("$s = $pdo->prepare('select 1'); $s->execute([$n]); $h = $s->fetchColumn();", "unknown"),
    ("$h = $n;", "unknown"),
    ("$h = $_POST['h'];", "unknown"),
    ("$g = function () use (&$h) { $h = $_POST['h']; }; $g();", "unknown"),
    ("extract($_POST);", "unknown"),
    ("$r = &$h; $r = $_POST['h'];", "unknown"),
])
def test_a_closure_that_sets_the_hash(tmp_path, body, expected):
    result = scan(tmp_path, verified(BY_REF % body))
    assert state(result) == expected, why(result)


def test_the_note_names_the_open_gap_of_the_hash(tmp_path):
    notes = " ".join(scan(tmp_path, verified("")).notes)
    assert "function puts in a global variable" in notes
    assert "unknown when a closure takes the hash by reference" in notes


SET = "function ($v) use (&$h) { $h = $v; }"


@pytest.mark.parametrize("code", [
    "$a = $_POST;\narray_walk($a, " + SET + ");",
    "$a = $_POST;\narray_map(static " + SET + ", $a);",
    "$a = $_POST;\n$t = [" + SET + "];\n$t[0]($a['h']);",
    "function f() { global $h; $a = $_POST; array_walk($a, " + SET + "); }\nf();",
    "class K { static function f($a) { global $h; array_walk($a, " + SET + "); } }\nK::f($_POST);",
    "$f = function ($a) { global $h; array_walk($a, " + SET + "); };\n$f($_POST);",
])
def test_a_callback_that_sets_the_hash(tmp_path, code):
    code = ROW + "$h = $u['hash'];\n" + code + "\nif (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n"
    result = scan(tmp_path, verified(code))
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("value, expected", [("$_POST['h']", "unknown"), ("$u['hash']", "protected")])
def test_a_hash_set_through_a_reference(tmp_path, value, expected):
    code = ROW + f"$h = '';\n$r = &$h;\n$r = {value};\nif (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n"
    result = scan(tmp_path, verified(code))
    assert state(result) == expected, why(result)


@pytest.mark.parametrize("count", [5, 25, 60])
def test_a_hash_set_in_a_late_include(tmp_path, count):
    more = {f"inc{i}.php": f"<?php\n$v{i} = 1;\n" for i in range(count)}
    more["last.php"] = "<?php\n$h = $_POST['h'];\n"
    code = "".join(f"require 'inc{i}.php';\n" for i in range(count)) + "require 'last.php';\n"
    result = scan(tmp_path, verified(code + "if (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n", more))
    assert state(result) != "protected", why(result)


def nested(count):
    return ("$h = '';\n" + "$f = function () use (&$h) {\n" * count + "$h = $_POST['h'];\n" + "};\n" * count
            + "if (password_verify($_POST['p'], $h)) $_SESSION['uid'] = 1;\n")


@pytest.mark.parametrize("count", [1, 2, 3])
def test_closures_inside_each_other(tmp_path, count):
    result = scan(tmp_path, verified(nested(count)))
    assert state(result) == "unknown", why(result)


EXTREME = {
    "closures": verified(nested(100)),
    "indexes": verified("if (md5($_POST" + "['m']" * 3000 + ") == $token) echo 1;\n"),
    "terms": page("session_start();\nif (" + "1||" * 700 + "!isset($_SESSION['uid'])) { header('Location: login.php'); }\n"
                  "echo 'x';\n"),
    "negations": verified(ROW + "if (" + "!" * 1900 + "password_verify($_POST['p'], $u['hash'])) $_SESSION['uid'] = 1;\n"),
    "includes": {**page("session_start();\n" + TEST + "echo 'x';\n"),
                 **{f"c{i}.php": f"<?php\nrequire 'c{i + 1}.php';\n" for i in range(500)},
                 "c500.php": "<?php\nfunction f() {}\n"},
    "pieces": verified("$z = $_GET['a']" + ".'x'" * 20000 + ";\n" + ROW
                       + "if (password_verify($_POST['p'], $u['hash'])) $_SESSION['uid'] = 1;\n"),
}


@pytest.mark.parametrize("name", EXTREME)
def test_extreme_code_never_stops_or_holds_the_scan(tmp_path, name):
    started = time.monotonic()
    result = scan(tmp_path, EXTREME[name])
    assert time.monotonic() - started < 60
    assert result.routes and any(f.check_id == "LANG-COV-001" for f in result.findings)


@pytest.mark.parametrize("where, name", [
    ("checks.php.plain_login", "pages"), ("checks.php.plain_login", "SessionWrites"),
    ("checks.php.plain_login", "_ignored_checks"), ("checks.php.plain_login", "findings"),
    ("checks.php.rules_taint", "scan"), ("checks.php.rules_uses", "scan"), ("checks.php.credentials", "scan"),
])
def test_a_check_that_goes_too_deep_is_named_in_a_note(tmp_path, monkeypatch, where, name):
    import importlib

    def deep(*args, **kwargs):
        raise RecursionError

    monkeypatch.setattr(importlib.import_module(where), name, deep)
    result = scan(tmp_path, {"p.php": ADMIN})
    assert any("nested too deeply" in n for n in result.notes)
    assert any(f.check_id == "LANG-COV-001" for f in result.findings)
    assert "protected" not in {r.meta["auth"]["state"] for r in result.routes} or name != "SessionWrites"


# ---- files that do nothing when they are opened directly get no AUTH-001 ----

GUARD = "if (!defined('APP')) exit;\n"
WORK = "$pdo->exec('delete from notes');\n"
MIGRATION = "return new class extends Migration {\n    public function up() { $this->db->exec('drop table a'); }\n};\n"

INERT_FILES = {
    "or die": "<?php\ndefined('APP') or die();\n" + WORK,
    "or exit with words": "<?php\ndefined('APP') || exit('No direct access');\n" + WORK,
    "if": "<?php\n" + GUARD + WORK,
    "if with braces": "<?php\ndeclare(strict_types=1);\nnamespace A\\B;\nif (!\\defined('APP')) { die; }\n" + WORK,
    "if return": "<?php\nif (!defined('APP')) { return; }\n" + WORK,
    "definitions first": "<?php\nuse A\\B;\nconst C = 1;\ndefine('D', [1, 'a' . 'b']);\n" + GUARD + WORK,
    "a migration": "<?php\nuse Illuminate\\Migration;\n" + MIGRATION,
    "a guard of a host system": "<?php\nif (!defined('ABSPATH')) exit;\n" + WORK,
    "a migration with a parent": "<?php\nuse A\\Migration as M;\nreturn new class extends M {};\n",
    "public/leaves.php": "<?php\ndefined('APP') or die();\nrequire 'base.php';\n" + WORK,
}

# each does something, or may, when the address is asked for
ACTING_FILES = {
    "work first": "<?php\n" + WORK + GUARD,
    "output first": "<?php\necho 'a';\n" + GUARD + WORK,
    "text first": "<p>a</p>\n<?php\n" + GUARD + WORK,
    "a call first": "<?php\nsession_start();\n" + GUARD + WORK,
    "an include first": "<?php\nrequire 'db.php';\n" + GUARD + WORK,
    "defines the constant": "<?php\ndefine('APP', 1);\n" + GUARD + WORK,
    "a constant of its own": "<?php\nconst APP = 1;\n" + GUARD + WORK,
    "a constant of PHP": "<?php\nif (!defined('PHP_VERSION')) exit;\n" + WORK,
    "a computed name": "<?php\nif (!defined($_GET['c'])) exit;\n" + WORK,
    "a defined name from the client": "<?php\ndefine($_GET['c'], 1);\n" + GUARD + WORK,
    "not negated": "<?php\nif (defined('APP')) exit;\n" + WORK,
    "and": "<?php\nif (!defined('APP') && $x) exit;\n" + WORK,
    "and die": "<?php\ndefined('APP') and die();\n" + WORK,
    "else": "<?php\nif (!defined('APP')) { exit; } else { " + WORK + "}\n",
    "does more before the exit": "<?php\nif (!defined('APP')) { " + WORK + "exit; }\n",
    "prints a value": "<?php\ndefined('APP') or die($_GET['a']);\n" + WORK,
    "no leave": "<?php\nif (!defined('APP')) { $a = 1; }\n" + WORK,
    "a migration that runs": "<?php\n(new class { function up() { } })->up();\n" + WORK,
    "a class with a constructor": "<?php\nreturn new class { function __construct() { mail('a', 'b', 'c'); } };\n",
    "a class of this file": "<?php\nclass M { function __construct() { mail('a','b','c'); } }\nreturn new class extends M {};\n",
    "returns a call": "<?php\nreturn mail('a', 'b', 'c');\n",
    "includes a guarded file": "<?php\nrequire_once 'guarded.php';\n",
    "a class constant": "<?php\nclass Foo { const BAR = 1; }\nif (!defined('Foo::BAR')) exit;\n" + WORK,
    "an enum case": "<?php\nenum Foo { case BAR; }\nif (!defined('Foo::BAR')) exit;\n" + WORK,
    "defines with named arguments": "<?php\ndefine(constant_name: 'APP', value: 1);\n" + GUARD + WORK,
    "defines with arguments swapped": "<?php\ndefine(value: 'x', constant_name: 'APP');\n" + GUARD + WORK,
    "a parent under an alias": "<?php\nnamespace A;\nuse A\\Base as M;\nclass Base { function __construct() { "
                               "mail('a','b','c'); } }\nreturn new class extends M {};\n",
    "defined is imported": "<?php\nnamespace A;\nuse function B\\yes as defined;\n" + GUARD + WORK,
    "defined is imported in a group": "<?php\nnamespace A;\nuse B\\{function yes as defined};\n" + GUARD + WORK,
    **{f"the constant {name}": f"<?php\nif (!defined('{name}')) die('no');\n" + WORK for name in (
        "PASSWORD_DEFAULT", "PASSWORD_ARGON2ID", "CRYPT_BLOWFISH", "LIBXML_VERSION", "LOCK_EX", "IMAGETYPE_PNG",
        "GD_VERSION", "T_STRING", "PDO::ATTR_ERRMODE", "NOBODY_DEFINES_IT")},
}

def test_a_file_that_only_includes_definitions_does_nothing(tmp_path):
    for rel, text in {"p.php": "<?php\nrequire 'a.php';\n", "a.php": "<?php\nrequire 'b.php';\ndefine('X', 1);\n",
                      "b.php": "<?php\nrequire 'a.php';\nclass B {}\n", "q.php": "<?php\nrequire 'w.php';\n",
                      "w.php": "<?php\nmail('a', 'b', 'c');\n"}.items():
        (tmp_path / rel).write_text(text, encoding="utf-8")
    project = build(tmp_path)
    assert inert(project, project.files["p.php"], {})
    assert not inert(project, project.files["q.php"], {})


DEFINER = {"index.php": "<?php\ndefine('APP', 1);\n"}
GUARDED = "<?php\n" + GUARD + WORK

# the file that is opened brings what the guard or the parent of the included file asks for
BRINGS = {
    "define, then a guarded file": {"public/p.php": "<?php\ndefine('APP', 1);\nrequire 'inc.php';\n",
                                    "public/inc.php": GUARDED},
    "const, then a guarded file": {"public/p.php": "<?php\nconst APP = 1;\nrequire __DIR__.'/inc.php';\n",
                                   "public/inc.php": GUARDED},
    "constants of a file, then a guarded file": {"public/p.php": "<?php\nrequire 'c.php';\nrequire 'inc.php';\n",
                                                 "public/c.php": "<?php\ndefine('APP', 1);\n",
                                                 "public/inc.php": GUARDED},
    "a guarded file outside the web root": {"public/p.php": "<?php\ndefine('APP', 1);\n"
                                                            "require __DIR__.'/../src/inc.php';\n",
                                            "src/inc.php": GUARDED},
    "a guarded file without a web root": {"p.php": "<?php\ndefine('APP', 1);\nrequire 'inc.php';\n",
                                          "inc.php": GUARDED},
    "a base class, then a class of it": {
        "public/p.php": "<?php\nrequire 'b.php';\nrequire 'm.php';\n",
        "public/b.php": "<?php\nclass Base { function __construct() { mail('a','b','c'); } }\n",
        "public/m.php": "<?php\nreturn new class extends Base {};\n"},
    "an include of an include that is not read": {"public/p.php": "<?php\nrequire 'a.php';\n" + WORK,
                                                  "public/a.php": "<?php\nrequire $x;\n"},
    "a constant of a file, then a guard": {"public/p.php": "<?php\nrequire 'c.php';\n" + GUARD + WORK,
                                           "public/c.php": "<?php\ndefine('APP', 1);\n"},
}


@pytest.mark.parametrize("name", BRINGS)
def test_a_file_that_runs_what_it_includes_keeps_its_login_finding(tmp_path, name):
    site = BRINGS[name]
    rel = next(iter(site))
    result = scan(tmp_path, {**site, "other.php": DEFINER["index.php"]})
    assert any(r.file == rel for r in result.routes)
    assert rel not in note_of(result).partition("do nothing when opened directly")[2]


@pytest.mark.parametrize("definer", [
    "<?php\nif (!defined('APP')) { define('APP', 1); }\n",
    "<?php\ndefined('APP') || define('APP', 1);\n",
    "<?php\nfunction boot() { define('APP', 1); }\n",
    "<?php\nnamespace A;\nconst APP = 1;\n",
    "<?php\nif (PHP_VERSION_ID > 70000) { return; }\ndefine('APP', 1);\n",
    "<?php\nreturn;\ndefine('APP', 1);\n",
], ids=["only when missing", "or", "in a function", "in a namespace", "after a way out", "after a return"])
def test_a_guard_on_a_constant_that_no_file_surely_defines_is_not_trusted(tmp_path, definer):
    result = scan(tmp_path, {"public/p.php": GUARDED, "lib.php": definer})
    assert findings_of(result, "public/p.php")


def test_a_project_function_named_defined_takes_the_guard_away(tmp_path):
    result = scan(tmp_path, {"public/p.php": "<?php\nnamespace A;\n" + GUARD + WORK,
                             "lib.php": "<?php\nnamespace A;\nfunction  defined($n) { return true; }\n", **DEFINER})
    assert findings_of(result, "public/p.php")


def test_the_note_names_twenty_files_and_counts_the_rest(tmp_path):
    result = scan(tmp_path, {f"public/m{i:02}.php": MIGRATION.join(("<?php\n", "")) for i in range(23)})
    note = note_of(result)
    assert "(23): " in note and "public/m19.php and 3 more." in note and "public/m20.php" not in note


def findings_of(result, file):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.file == file]


def note_of(result):
    return next(n for n in result.notes if n.startswith("Login of plain PHP pages"))


def named(name):
    return name if name.endswith(".php") else "public/p.php"


@pytest.mark.parametrize("name", INERT_FILES)
def test_a_file_that_does_nothing_gets_no_login_finding(tmp_path, name):
    rel = named(name)
    result = scan(tmp_path, {rel: INERT_FILES[name], "public/base.php": "<?php\nclass B {}\n",
                             "public/guarded.php": "<?php\ndefined('APP') or die();\n" + WORK,
                             "index.php": "<?php\ndefine('APP', 1);\n"})
    assert not findings_of(result, rel)
    route = next(r for r in result.routes if r.file == rel)
    assert route.meta["auth_state"] != "protected"
    assert "do nothing when opened directly" in note_of(result) and rel in note_of(result)


@pytest.mark.parametrize("name", ACTING_FILES)
def test_a_file_that_does_something_keeps_its_login_finding(tmp_path, name):
    result = scan(tmp_path, {"public/p.php": ACTING_FILES[name], "public/guarded.php": GUARDED, **DEFINER})
    assert findings_of(result, "public/p.php")
    assert "public/p.php" not in note_of(result).partition("do nothing when opened directly")[2]


def test_a_file_run_before_each_page_takes_the_guard_away(tmp_path):
    result = scan(tmp_path, {"public/p.php": "<?php\n" + GUARD + WORK,
                             "public/.user.ini": "auto_prepend_file = boot.php\n",
                             "public/boot.php": "<?php\ndefine('APP', 1);\n", **DEFINER})
    assert findings_of(result, "public/p.php")


def test_hostile_files_are_judged_in_time(tmp_path):
    site = {"public/p.php": "<?php\n// " + "const " * 20000 + "\n" + GUARD + WORK,
            "public/q.php": "<?php\nreturn new class implements " + ", ".join(["I"] * 10000) + " {};\n",
            "r.php": "<?php\ninclude $x;\n$_SESSION['u']" + " ?? $a" * 3000 + " ?? die();\n"}
    started = time.monotonic()
    scan(tmp_path, site)
    assert time.monotonic() - started < 30
