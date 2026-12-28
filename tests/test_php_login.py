"""The login of plain PHP pages. The negatives come first: none of them may ever read as protected."""
import time

import pytest

from checks.php.login import EFFECT, PROOF, UNKNOWN, Step, judge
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
    ("if (!$_SESSION['admin']) { header('Location: /'); }\necho 'x';\n", None),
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
