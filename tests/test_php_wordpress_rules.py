"""WordPress: one handler or registration for each rule whose loss would call more open, or list less."""
import pytest

from checks.php import wordpress, wordpress_access
from tests.test_php_wordpress import AJAX, DELETE, HEADER, finding, handler, plugin, scan, state, why

REST = "/wp-json/a/v1/x"
OPEN = "add_action('wp_ajax_nopriv_x', 'h');\n"
H = f"function h() {{ {DELETE} }}\n"
LONG = "a" * 320
EXIT = "function stop() { exit; }\n"
MAY = "function may() { return 1; }\n"
CHAIN = "".join(f"function a{i}() {{ a{i + 1}(); }}\n" for i in range(7))
CHAIN += "function a7() { if (!current_user_can('x')) wp_die(); }\n"

# the body of an open handler that deletes, what stands beside it, and what the reason names
DOUBTS = {
    "too deep": ("a0();\n", CHAIN, "too deep"),
    "generator": ("yield 1;\n", "", "a generator"),
    "too much code": ("$a = 1;\n" * 8000, "", "more code than is followed"),
    "??": ("may() ?? wp_die();\n", MAY, "may be a check"),
    "include": ("include $f;\n", "", "an include that is not one file"),
    "include of a part": ("require ABSPATH . 'wp-admin/includes/' . $f;\n", "", "an include"),
    "include above": ("require ABSPATH . 'wp-admin/includes/../../x.php';\n", "", "an include"),
    "include from elsewhere": ("require MYDIR . 'wp-admin/includes/a.php';\n", "", "an include"),
    "include of the plugins": ("require ABSPATH . 'wp-content/x.php';\n", "", "an include"),
    "comparison": ("update_option('a', $_GET['k'] === $key);\n", "", "a password or a key"),
    "long comparison": (f"$x = $_GET['k'] === $k . '{LONG}';\n", "", "a long comparison"),
    "after who the user is": ("get_current_user_id();\nif (!isset($_POST['a'])) wp_die();\n", "", "may be a check"),
    "elseif": ("if ($a) { echo 1; } elseif (!may()) { wp_die(); }\n", MAY, "may be a check"),
    "throw": ("if (!may()) throw $e;\n", MAY, "may be a check"),
    "throw alone": ("if ($_SERVER['HTTP_X'] !== 'a') throw $e;\n", "", "may be a check"),
    "guards only the database": ("global $wpdb; if ($_SERVER['HTTP_X']) { $wpdb->delete('t', []); }\n", "",
                                 "may be a check"),
    "or wp_die": ("may() || wp_die();\n", MAY, "may be a check"),
    "or a function that ends": ("may() || stop();\n", MAY + EXIT, "may be a check"),
    "guards the database": ("global $wpdb; if (may()) { $wpdb->delete('t', []); }\n", MAY, "may be a check"),
    "another object's get_param": ("$o->get_param('a');\n", "", "what get_param() does"),
    "another class": ("new Lib();\n", "", "does is not known"),
    "a variable function": ("$f();\n", "", "what $f() does"),
    "extract": ("extract($_POST);\n", "", "extract() decides"),
    "hash_equals": ("$ok = hash_equals($a, $b);\n", "", "hash_equals() decides"),
    "a reading name as a statement": ("get_rid_of_it();\n", "", "what get_rid_of_it() does"),
    "a callback by name": ("array_map('lib_fn', $a);\n", "", "what array_map() does"),
    "a callback of PHP": ("array_map('extract', $a);\n", "", "what array_map() does"),
    "long condition": (f"if (!isset($_POST['{LONG}'])) wp_die();\n", "", "may be a check"),
    "given to a helper": ("g(may());\n", MAY + "function g($ok) { if (!$ok) wp_die(); }\n", "may be a check"),
    "session": ("if (empty($_SESSION)) wp_die();\n", "", "may be a check"),
    "cookies": ("if (!$_COOKIE) wp_die();\n", "", "may be a check"),
    "server": ("if (!$_SERVER['HTTP_X']) wp_die();\n", "", "may be a check"),
    "another operator": ("if (!($_GET['m'] & 4)) wp_die();\n", "", "may be a check"),
    "one side of and": ("if (isset($_GET['a']) && !may()) wp_die();\n", MAY, "may be a check"),
    "a method": ("$q = new WP_Query(); if (!$q->ok()) wp_die();\n", "", "may be a check"),
    "in_array of a variable": ("if (!in_array($_POST['k'], $keys)) wp_die();\n", "", "may be a check"),
    "looked up by the request": ("if (!get_option($_GET['k'])) wp_die();\n", "", "may be a check"),
    "asked of a function": ("if (!is_numeric(may())) wp_die();\n", MAY, "may be a check"),
    "kept in a list": ("list($ok) = may(); if (!$ok) wp_die();\n", MAY, "may be a check"),
    "kept in an array": ("$a['ok'] = may(); if (!$a['ok']) wp_die();\n", MAY, "may be a check"),
    "kept and long": (f"$ok = $_GET['{LONG}']; if (!$ok) wp_die();\n", "", "may be a check"),
    "kept twice": ("$a = may(); $b = $a; if (!$b) wp_die();\n", MAY, "may be a check"),
}


@pytest.mark.parametrize("name", DOUBTS)
def test_a_doubt_on_the_way_is_said(tmp_path, name):
    body, more, said = DOUBTS[name]
    result = plugin(tmp_path, handler(body + DELETE) + more)
    assert (state(result), finding(result)) == ("unknown", "review"), why(result)
    assert said in why(result), why(result)


def test_a_check_behind_a_return_in_a_goto_is_named(tmp_path):
    body = "goto a;\nreturn;\na:\nif (!current_user_can('x')) wp_die();\n"
    result = plugin(tmp_path, handler(body + DELETE))
    assert "`current_user_can('x')` is checked" in why(result)


@pytest.mark.parametrize("body", ["g();\n", "if ($a) { echo 1 $$$ ; }\n"])
def test_code_that_was_not_read(tmp_path, body):
    broken = "<?php\nfunction g() { echo 1 $$$ ; }\n"
    result = plugin(tmp_path, handler(body + DELETE), **{"broken.php": broken})
    assert state(result) == "unknown", why(result)
    assert "not read" in why(result) or "not known" in why(result)


@pytest.mark.parametrize("permission", [
    "true", "function () { return false; }", "function () { return null; }", "'perm'",
])
def test_a_permission_callback_that_lets_not_everyone_through(tmp_path, permission):
    code = (f"register_rest_route('a/v1', '/x', ['callback' => 'h', 'permission_callback' => {permission}]);\n" + H
            + "function perm() { return false; }\n")
    result = plugin(tmp_path, code)
    assert state(result, REST) == "unknown", why(result, REST)


def test_a_key_that_is_computed_may_be_the_permission_callback(tmp_path):
    result = plugin(tmp_path, "register_rest_route('a/v1', '/x', ['callback' => 'h', $k => 'can']);\n" + H)
    assert state(result, REST) == "unknown"


@pytest.mark.parametrize("code,count", [
    ("add_action('wp_ajax_x', 'a');\nadd_action('wp_ajax_x', 'h');\nfunction a() {}\n", 2),
    ("add_action('wp_ajax_x', 'gone');\nadd_action('wp_ajax_x', 'gone');\n", 2),
])
def test_registrations_that_differ_are_all_listed(tmp_path, code, count):
    result = plugin(tmp_path, code + H)
    assert len([r for r in result.routes if r.path == AJAX]) == count


@pytest.mark.parametrize("first,second", [
    ("'methods' => 'GET'", "'methods' => 'POST'"),
    ("'permission_callback' => '__return_true'", "'permission_callback' => 'is_user_logged_in'"),
])
def test_two_routes_of_one_address(tmp_path, first, second):
    code = "".join(f"register_rest_route('a/v1', '/x', ['callback' => 'h', {o}]);\n" for o in (first, second))
    result = plugin(tmp_path, code + H)
    assert len([r for r in result.routes if r.path == REST]) == 2


def test_entry_points_are_listed_when_the_time_is_spent(tmp_path, monkeypatch):
    monkeypatch.setattr(wordpress, "SCAN_SECONDS", -1.0)
    code = handler(DELETE) + "add_action('init', 'i');\nfunction i() { register_post_type('a'); }\n"
    result = plugin(tmp_path, code)
    assert state(result) == "unknown" and state(result, "hook:init") == "unknown"


@pytest.mark.parametrize("code", [
    "const HOOK = 'wp_ajax_nopriv_other';",
    "add_action(...$args);",
    "add_action(hook_name: $n, callback: 'h');",
    "register_rest_route('a/v1', '/y', ['callback' => 'h', 'args' => ['a' => ['default' => 'wp_ajax_nopriv_z']]]);",
])
def test_what_gave_no_entry_point_is_said(tmp_path, code):
    result = plugin(tmp_path, code + "\n" + H)
    assert any("incomplete" in f.title and "sample.php:5" in f.description for f in result.findings), result.notes


@pytest.mark.parametrize("code,path", [
    ("my_add('wp_ajax_nopriv_x', 'h');\n", AJAX),
    ("add_action('admin_post_nopriv', 'h');\n", "/wp-admin/admin-post.php?action="),
    ("add_action('admin_post', 'h');\n", "/wp-admin/admin-post.php?action="),
    ("register_rest_route('a/v1', '/x', ['methods' => 'POST']);\n", REST),
])
def test_it_is_listed_as_an_entry_point(tmp_path, code, path):
    result = plugin(tmp_path, code + H)
    assert [r for r in result.routes if r.path == path], [r.path for r in result.routes]


@pytest.mark.parametrize("code", [
    "if (is_admin()) {} elseif (may()) { " + OPEN + "}\n",
    "match (may()) { 1 => add_action('wp_ajax_nopriv_x', 'h') };\n",
    "switch (may()) { case 1: add_action('wp_ajax_nopriv_x', 'h'); }\n",
    "may() && add_action('wp_ajax_nopriv_x', 'h');\n",
    "if (!may()) { exit; }\n" + OPEN,
    "if (!may()) { die; }\n" + OPEN,
])
def test_a_registration_that_hangs_on_something(tmp_path, code):
    result = plugin(tmp_path, code + H + MAY)
    assert state(result) == "unknown", why(result)
    assert "it is added" in why(result)


@pytest.mark.parametrize("code", [
    "abstract class A { static function r() { add_action('wp_ajax_nopriv_x', [__CLASS__, 'm']); }\n"
    " abstract static function m(); }\n",
    "class A { static function r() { add_action('wp_ajax_nopriv_x', [static::class, 'm']); }\n"
    " static function m() { delete_option('k'); } }\n"
    "class B extends A { static function m() { if (!current_user_can('x')) wp_die(); } }\n",
])
def test_a_method_that_may_be_another(tmp_path, code):
    result = plugin(tmp_path, code)
    assert state(result) == "unknown", why(result)


def test_a_hook_name_that_is_only_begun(tmp_path):
    result = plugin(tmp_path, 'add_action("wp_ajax_nopriv_x$y" . \'\', \'h\');\n' + H)
    assert state(result, "/wp-admin/admin-ajax.php?action=*") == "unknown"


def test_a_constant_that_a_subclass_may_change(tmp_path):
    code = ("class A { const HOOK = 'wp_ajax_nopriv_x';\n"
            " static function r() { add_action(static::HOOK, 'h'); } }\n"
            "class B extends A { const HOOK = 'wp_ajax_nopriv_y'; }\n")
    result = plugin(tmp_path, code + H)
    assert any("may be missing" in n for n in result.notes), [r.path for r in result.routes]


@pytest.mark.parametrize("body", [
    "delete_option($$n);",
    "new K;",
    "new $class();",
    "$x->y = 1; delete_option($x->y);",
])
def test_an_early_handler_that_reads_through_something(tmp_path, body):
    code = (f"add_action('init', 'h');\nfunction h() {{ {body} }}\n"
            "class K { function __construct() { delete_option($_GET['a']); } }\n")
    result = plugin(tmp_path, code)
    assert [r for r in result.routes if r.path == "hook:init"], result.notes


def test_a_wordpress_folder_is_not_needed_for_the_signs(tmp_path):
    result = scan(tmp_path, {"a.php": HEADER, "b.php": "<?php\nfunction h() {}\n"})
    assert any("WordPress entry points" in n for n in result.notes)


def test_a_hook_without_an_action_needs_no_login_when_it_is_the_nopriv_one(tmp_path):
    result = plugin(tmp_path, "add_action('admin_post_nopriv', 'h');\n" + H)
    path = "/wp-admin/admin-post.php?action="
    assert "a login is needed" not in why(result, path) and "open to anyone" in why(result, path)


def test_an_included_file_that_was_not_read(tmp_path):
    result = plugin(tmp_path, handler("include __DIR__ . '/broken.php';\n" + DELETE),
                    **{"broken.php": "<?php\necho 1 $$$ ;\n"})
    assert state(result) == "unknown" and "code that was not read" in why(result), why(result)


# each body registers and does nothing else that is unknown, so only the one source can list the handler
@pytest.mark.parametrize("code", [
    "function h($wp) { register_post_type($wp); }",
    "function h() { global $a; register_post_type($a); }",
    "function h() { static $s; register_post_type($s); }",
    "function h() { $f = function () use ($x) { register_post_type($x); }; }",
    "function h() { register_post_type($this->a); }",
    "function h() { register_post_type(K::$b); }",
    "function h() { $x = $this->a; register_post_type($x); }",
    "function h() { include __DIR__ . '/broken.php'; }",
    "function h() { echo 1 1; }",
    "abstract class A { abstract static function m(); static function r() { self::m(); } }\n"
    "function h() { A::r(); }",
])
def test_one_source_alone_lists_an_early_handler(tmp_path, code):
    result = plugin(tmp_path, "add_action('init', 'h');\n" + code + "\n",
                    **{"broken.php": "<?php\necho 1 $$$ ;\n"})
    assert state(result, "hook:init") == "unknown", result.notes


def test_an_early_handler_beyond_the_budget_is_listed(tmp_path, monkeypatch):
    monkeypatch.setattr(wordpress_access, "_ALL_NODES", 2)
    result = plugin(tmp_path, "add_action('init', 'h');\nfunction h() { register_post_type('a'); }\n")
    assert state(result, "hook:init") == "unknown", result.notes


def test_a_variable_that_is_only_named_like_a_constant_of_wordpress(tmp_path):
    result = plugin(tmp_path, handler("require $ABSPATH . 'wp-admin/includes/file.php';\n" + DELETE))
    assert state(result) == "unknown" and "an include" in why(result), why(result)


def test_an_early_handler_with_a_value_from_anywhere_is_listed(tmp_path):
    result = plugin(tmp_path, "add_action('init', 'h');\nfunction h() { register_post_type(constant('X')); }\n")
    assert state(result, "hook:init") == "unknown", result.notes


@pytest.mark.parametrize("code", [
    # a check whose answer is only kept may be acted on later
    OPEN + H + "add_action('init', 'g');\nfunction g() { register_post_type('a', ['p' => current_user_can('x')]); }\n",
    # the handler ends the request itself, and the callback after it too
    OPEN + "function h() { delete_option('k'); wp_die(); }\n"
    "add_action('wp_ajax_nopriv_x', 'g', 1);\nfunction g() { exit; }\n",
])
def test_what_may_refuse_elsewhere(tmp_path, code):
    result = plugin(tmp_path, code)
    found = [r for r in result.routes if r.path == AJAX and r.handler_name == "h"]
    assert [r.meta["auth"]["state"] for r in found] == ["unknown"], [r.meta["auth"]["reasons"] for r in found]


@pytest.mark.parametrize("registration,path", [
    ("add_action('admin_post_nopriv_x', 'h');", "/wp-admin/admin-post.php?action=x"),
    ("add_menu_page('t', 't', 'read', 's', 'h');", "/wp-admin/admin.php?page=s"),
])
def test_an_admin_init_callback_may_guard_every_admin_entry_point(tmp_path, registration, path):
    more = "add_action('admin_init', 'g');\nfunction g() { if (!current_user_can('x')) wp_die(); }\n"
    result = plugin(tmp_path, registration + "\n" + H + more)
    assert state(result, path) == "unknown", why(result, path)


def test_routes_that_differ_in_their_argument_callbacks(tmp_path):
    code = "".join(f"register_rest_route('a/v1', '/x', ['callback' => 'h'{args}]);\n"
                   for args in ("", ", 'args' => ['k' => ['validate_callback' => 'g']]"))
    result = plugin(tmp_path, code + H + "function g($v) { return 1; }\n")
    assert sorted(r.meta["auth"]["state"] for r in result.routes if r.path == REST) == ["unknown", "unprotected"]


@pytest.mark.parametrize("register", [
    "['callback' => 'h', 'args' => ['k' => ['validate_callback' => 'C::ok']]]",
    "['args' => ['k' => ['validate_callback' => 'g']], ['callback' => 'h']]",
])
def test_argument_callbacks_of_the_project(tmp_path, register):
    code = f"register_rest_route('a/v1', '/x', {register});\nfunction g($v) {{ return 1; }}\n"
    result = plugin(tmp_path, code + H + "class C { static function ok($v) { return 1; } }\n")
    assert state(result, REST) == "unknown", why(result, REST)


def test_a_variable_variable_in_an_early_handler(tmp_path):
    result = plugin(tmp_path, "add_action('init', 'h');\nfunction h() { register_post_type($$n); }\n")
    assert state(result, "hook:init") == "unknown", result.notes


def test_a_permission_callback_that_was_not_read_to_the_end(tmp_path):
    code = "register_rest_route('a/v1', '/x', ['callback' => 'h', 'permission_callback' => 'p']);\n"
    result = plugin(tmp_path, code + H + "function p() { return true; @@ }\n")
    assert state(result, REST) == "unknown", why(result, REST)
