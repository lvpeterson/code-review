"""WordPress: what must be seen as a check, what must never vanish, and what is not certain. Each point has its
twin, which must stay unprotected or certain."""
import time

import pytest

from tests.test_php_wordpress import (AJAX, DELETE, GUARD, LOGIN, checked, finding, handler, plugin, route,
                                      severity, state, why)

REST = "/wp-json/a/v1/x"
CAN = "current_user_can('manage_options')"
OPEN_AJAX = "add_action('wp_ajax_nopriv_x', 'h');\n"
ERRORS = f"function can() {{ if (!{CAN}) return new WP_Error('no'); return true; }}\n"
NULLS = f"function can() {{ if ({CAN}) {{ return true; }} }}\n"
INCOMPLETE = "The list of WordPress entry points is incomplete"


def rest(permission, extra=""):
    return ("register_rest_route('a/v1', '/x', ['methods' => 'POST', 'callback' => 'h', "
            f"'permission_callback' => {permission}]);\nfunction h($r) {{ {DELETE} }}\n{extra}")


def unknown_for_review(result, path=AJAX):
    assert state(result, path) == "unknown", why(result, path)
    assert finding(result, path) == "review"


def incomplete(result):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.title == INCOMPLETE]


# ---------------------------------------------------------------- 1, 2. helpers, and what follows a check

@pytest.mark.parametrize("code", [
    handler("if (!can()) wp_die();\n" + DELETE) + ERRORS,
    handler("if (false === can()) wp_die();\n" + DELETE) + NULLS,
    handler("if (!can()) wp_die();\n" + DELETE) + f"function can() {{ {DELETE} return {CAN}; }}\n",
    handler(f"if ({CAN}) {{ update_option('a', 1); }}\nwp_send_json_success(wp_delete_post($_POST['id']));"),
    handler(f"if (!{CAN}) {{ update_option('a', 1); wp_die(); }}\n" + DELETE),
    handler(f"if (!{CAN}) wp_die('no', 'no', ['exit' => false]);\n" + DELETE),
])
def test_a_check_in_any_shape_is_named(tmp_path, code):
    checked(plugin(tmp_path, code))


@pytest.mark.parametrize("permission,extra", [
    ("'perm'", f"function perm(): int {{ return {CAN}; }}\n"), ("fn(): int => " + CAN, ""),
    ("'perm'", "function perm(): int { return true === 1; }\n"), ("'perm'", "function perm(): bool { return 0; }\n"),
    ("'can'", ERRORS), ("'can'", NULLS),
])
def test_a_permission_callback_that_is_not_open(tmp_path, permission, extra):
    unknown_for_review(plugin(tmp_path, rest(permission, extra)), REST)


def test_a_check_with_a_change_in_its_arguments(tmp_path):
    body = "if (!current_user_can('manage_options', wp_delete_post($_POST['id']))) wp_die();"
    result = plugin(tmp_path, handler(body))
    unknown_for_review(result)
    assert "`current_user_can('manage_options', wp_delete_post($_POST['id']))` is checked" in why(result)


# ---------------------------------------------------------------- 3, 4, 6. on the way to the check

@pytest.mark.parametrize("code", [
    handler("a();\n" + DELETE)
    + f"function b() {{ {GUARD} }}\nfunction a() {{ if (!empty($_POST['s'])) return; b(); }}\n",
    handler("a();\n" + DELETE) + f"function b() {{ {GUARD} }}\nfunction m() {{ b(); }}\n"
                                 "function a() { foreach ($_POST as $p) { return; } m(); }\n",
    handler("array_map('wp_delete_post', $_POST['ids']);\n" + GUARD),
    handler("$x = array_map('wp_delete_post', $_POST['ids']);\n" + GUARD),
    handler("usort($a, 'mine');\n" + GUARD + DELETE) + "function mine($a, $b) { return 0; }\n",
    handler("call_user_func($_GET['f']);\n" + GUARD + DELETE),
    handler("$a = `rm $_POST[f]`;\n" + GUARD),
    handler("readfile('/etc/' . $_GET['f']);\n" + GUARD + DELETE),
    handler("print_r(get_option('secret'));\n" + GUARD + DELETE),
    handler("printf('%s', get_option('secret'));\n" + GUARD + DELETE),
    handler("the_content();\n" + GUARD + DELETE),
    handler("$_SESSION['admin'] = 1;\n" + GUARD + DELETE),
    handler("global $u; $u = 1;\n" + GUARD + DELETE),
    handler("setcookie('a', '1');\n" + GUARD + DELETE),
    handler("g();\n" + DELETE) + f"function g() {{ {GUARD} yield 1; }}\n",
    handler("goto run;\n" + GUARD + "run:\n" + DELETE),
    handler(GUARD + DELETE + "yield 1;"),
    handler("new K;\n" + GUARD) + "class P0 { function __construct() { wp_delete_post($_POST['id']); } }\n"
                                  "class K extends P0 {}\n",
    handler("require ABSPATH . 'wp-content/plugins/other/' . $n;\n" + GUARD + DELETE),
])
def test_what_comes_before_the_check_must_be_understood(tmp_path, code):
    result = plugin(tmp_path, code)
    assert state(result) != "protected", why(result)
    assert finding(result) is not None


def test_an_open_callback_that_deletes_is_still_high(tmp_path):
    result = plugin(tmp_path, handler("array_map('wp_delete_post', (array) $_POST['ids']);"))
    assert (state(result), finding(result)) == ("unprotected", "review")


# ---------------------------------------------------------------- 5, 8. what the project changes

@pytest.mark.parametrize("change", [
    "add_filter('user_has_cap', 'm');", "add_filter('determine_current_user', 'm');",
    "get_role('subscriber')->add_cap('do_x');", "wp_roles()->add_cap('subscriber', 'do_x');",
])
def test_a_project_that_changes_who_has_what_changes_no_state(tmp_path, change):
    code = handler("if (!current_user_can('do_x')) wp_die();\n" + DELETE) + change + "\n"
    checked(plugin(tmp_path, code), check="current_user_can('do_x')")


def test_a_die_handler_of_the_project(tmp_path):
    hook = "add_filter('wp_die_ajax_handler', function () { return 'mine'; });\n"
    result = plugin(tmp_path, handler(GUARD + DELETE) + hook)
    checked(result)
    assert "wp_die does (sample.php:" in why(result)


@pytest.mark.parametrize("parent", ["Base", "Lib\\Split_TestCase"])
def test_a_die_handler_in_a_class_that_only_looks_like_a_test(tmp_path, parent):
    add = f"class T extends {parent} {{ function x() {{ add_filter('wp_die_handler', 'f'); }} }}\n"
    result = plugin(tmp_path, handler("wp_die('x', 'x', 200);\n" + DELETE) + add)
    assert finding(result) is not None


# ---------------------------------------------------------------- 7. capabilities

@pytest.mark.parametrize("check", [
    "current_user_can('edit_user', get_current_user_id())", "current_user_can('read_post', $_POST['id'])",
    "current_user_can('edit_post', $id)", "user_can(1, 'x')", "is_super_admin()",
])
def test_checks_of_other_kinds_are_named(tmp_path, check):
    checked(plugin(tmp_path, handler(f"if (!{check}) wp_die();\n" + DELETE)), check=check)


def test_a_menu_page_with_a_meta_capability(tmp_path):
    code = "add_menu_page('t', 'm', 'edit_user', 'slug', 'h');\nfunction h() { delete_option('k'); }\n"
    result = plugin(tmp_path, code)
    path = "/wp-admin/admin.php?page=slug"
    assert (state(result, path), finding(result, path)) == ("unknown", "review")
    assert "a login is needed by WordPress" in why(result, path)


# ---------------------------------------------------------------- 9, 11. nothing vanishes

SAVE = "class A { function save() { update_option('a', $_POST['v']); } }\n"


@pytest.mark.parametrize("registration,path", [
    ("$l->add_action('admin_init', new A, 'save');", "hook:admin_init"),
    ("$this->loader->add_action('init', $a, 'save');", "hook:init"),
    ("Loader::add_filter('template_redirect', 'A', 'save');", "hook:template_redirect"),
    ("$l->add_shortcode('x', [new A, 'save']);", "shortcode:[x]"),
    ("$l->add_action('wp_ajax_nopriv_x', new A, 'save');", AJAX),
])
def test_registrations_of_loader_classes(tmp_path, registration, path):
    result = plugin(tmp_path, SAVE + registration + "\n")
    assert (state(result, path), finding(result, path)) == ("unknown", "review")
    assert len(incomplete(result)) == 1


@pytest.mark.parametrize("registration", [
    "call_user_func('add_action', 'wp_ajax_nopriv_x', 'h');",
    "call_user_func_array('add_action', ['wp_ajax_nopriv_x', 'h']);",
    "use function add_action as on;\non('wp_ajax_nopriv_x', 'h');",
])
def test_registrations_by_another_name(tmp_path, registration):
    result = plugin(tmp_path, registration + "\nfunction h() { update_option('a', $_POST['a']); }\n")
    assert (state(result), finding(result)) == ("unprotected", "review")
    assert not incomplete(result)


def test_an_imported_rest_route_under_another_name(tmp_path):
    code = ("namespace N;\nuse function register_rest_route as rr;\n"
            "rr('a/v1', '/x', ['callback' => 'N\\h']);\nfunction h($r) { " + DELETE + " }\n")
    assert (state(plugin(tmp_path, code), REST), finding(plugin(tmp_path, code), REST)) == ("unprotected", "review")


@pytest.mark.parametrize("code", [
    "$f = 'add_action'; $f('wp_ajax_nopriv_x', 'h');",
    "$f = 'add_action'; $f('init', 'h');",
    "new Lib\\Hook('wp_ajax_nopriv_x', 'h');",
    "Lib\\Ajax::add('h', 'wp_ajax_nopriv_x');",
    "Lib\\Hooks::on(['wp_ajax_nopriv_x' => 'h']);",
    "class S { static function hooks() { return ['admin_post_nopriv_x' => 'h']; } }",
    "class S { #[Lib\\Action('wp_ajax_nopriv_x')] function h() {} }",
    "class S extends Lib\\C { function r() { $this->register_rest_route('a/v1', '/x', $args); } }",
    "class S extends Lib\\C { function r() { $this->route('/x', ['permission_callback' => '__return_true']); } }",
    "$map[\"wp_ajax_nopriv_$n\"] = 'h';",
])
def test_a_hook_name_that_gave_no_entry_point_is_said(tmp_path, code):
    result = plugin(tmp_path, code + "\nfunction h() { " + DELETE + " }\n")
    found = incomplete(result)
    assert len(found) == 1 and "sample.php:5" in found[0].description, result.notes


@pytest.mark.parametrize("code", [
    "add_action('wp_ajax_nopriv_x', 'h');\nremove_action('wp_ajax_nopriv_x', 'h');",
    "if (has_action('wp_ajax_x')) { do_action('admin_post_y'); }\nfunction_exists('add_action');",
    "class T extends WP_UnitTestCase { function x() { $this->go('wp_ajax_x'); } }",
])
def test_what_registers_nothing_is_not_said(tmp_path, code):
    result = plugin(tmp_path, code + "\nfunction h() {}\n")
    assert not incomplete(result)
    assert len([r for r in result.routes if "action=" in r.path]) <= 1


def test_one_finding_says_that_the_list_is_incomplete(tmp_path):
    code = "call_user_func_array('add_action', $args);\n" + "add_action($hook, 'h');\n" * 30
    found = incomplete(plugin(tmp_path, code))
    assert len(found) == 1
    assert found[0].confidence == "REVIEW"
    assert "(31)" in found[0].description and "and 11 more" in found[0].description


# ---------------------------------------------------------------- 10. init-type handlers

EARLY = "add_action('admin_init', 'h');\n"


@pytest.mark.parametrize("body,more", [
    ("include __DIR__ . '/save.php';", {"save.php": "<?php\nupdate_option('a', $_POST['v']);\n"}),
    ("array_map('g', ['a', 'b']);", {}),
    ("call_user_func('g');", {}),
    ("update_option('a', $GLOBALS['_POST']['a']);", {}),
    ("$x = getallheaders(); update_option('a', $x['X-A']);", {}),
    ("update_option('a', filter_input(INPUT_POST, 'a'));", {}),
    ("update_option('a', file_get_contents('php://input'));", {}),
])
def test_early_handlers_that_read_the_request_another_way(tmp_path, body, more):
    code = EARLY + f"function h() {{ {body} }}\nfunction g($k = 'a') {{ update_option($k, $_POST[$k]); }}\n"
    result = plugin(tmp_path, code, **more)
    assert finding(result, "hook:admin_init") is not None


@pytest.mark.parametrize("body", [
    "include $file;", "$f();", "$this->$m();", "call_user_func($f);", "array_map($f, $a);", "$x = $GLOBALS[$n];",
    "$r = Lib\\Request::capture(); if ($r->get('go')) delete_option('a');", "$v = new Lib\\Input();",
    "global $req; if ($req->has('v')) delete_option('a');", "$v = Lib\\get('v'); delete_option($v);",
    "$v = lib_input('v'); delete_option($v);", "do_action('my_go');",
])
def test_early_handlers_where_reading_cannot_be_excluded_are_listed_as_unknown(tmp_path, body):
    result = plugin(tmp_path, EARLY + f"function h() {{ {body} update_option('a', 1); }}\n")
    assert (state(result, "hook:admin_init"), finding(result, "hook:admin_init")) == ("unknown", "review")
    assert "reads the request is not known (sample.php:6)" in why(result, "hook:admin_init")


def test_an_early_handler_that_surely_reads_nothing_is_not_counted(tmp_path):
    body = "require_once ABSPATH . 'wp-admin/includes/file.php'; register_post_type('a'); g();"
    result = plugin(tmp_path, EARLY + f"function h() {{ {body} }}\nfunction g() {{ register_taxonomy('a', 'b'); }}\n")
    assert not [r for r in result.routes if r.path.startswith("hook:")]
    assert not incomplete(result)


# ---------------------------------------------------------------- 12-15. what is not certain

UPDATE = "update_option('a', $_POST['v']);"


@pytest.mark.parametrize("code", [
    handler("$ok = is_super_admin(); if (!$ok) wp_die();\n" + UPDATE),
    handler("is_super_admin() || wp_die();\n" + UPDATE),
    handler("may() or die();\n" + UPDATE) + "function may() { return 1; }\n",
    handler("is_super_admin() ? null : wp_die();\n" + UPDATE),
    handler("$ok = $_SERVER['REMOTE_ADDR'] === '127.0.0.1'; if (!$ok) wp_die();\n" + UPDATE),
    handler("g(is_super_admin());\n" + UPDATE) + "function g($ok) { if (!$ok) wp_die(); }\n",
    handler("global $wpdb; $id = $wpdb->get_var($wpdb->prepare('SELECT id FROM t WHERE token=%s', $_GET['token']));\n"
            "if (!$id) wp_die('bad link'); $wpdb->update('t', ['ok' => 1], ['id' => $id]);"),
    handler("$key = 'c_' . sanitize_key($_GET['token']); $id = get_transient($key); if (!$id) wp_die('bad');\n"
            "update_user_meta($id, 'ok', 1);"),
    handler("if (!get_transient('c_' . $_GET['token'])) wp_die();\n" + UPDATE),
    handler("if (!defined('WP_CLI')) return;\n" + UPDATE),
    handler("if (!defined('WP_CLI') || !WP_CLI) return;\n" + UPDATE),
])
def test_what_may_be_a_check_is_unknown(tmp_path, code):
    result = plugin(tmp_path, code)
    assert (state(result), finding(result)) == ("unknown", "review"), why(result)


@pytest.mark.parametrize("body", [
    "$id = absint($_POST['id']); if (!$id) wp_die();",
    "if (!defined('ABSPATH')) exit;",
    "isset($_POST['v']) || wp_die();",
    "$r = wp_insert_post([]); if (is_wp_error($r)) wp_die();",
])
def test_what_is_no_check_stays_unprotected(tmp_path, body):
    result = plugin(tmp_path, handler(body + "\n" + UPDATE))
    assert (state(result), finding(result), severity(result)) == ("unprotected", "review", "high"), why(result)


@pytest.mark.parametrize("code", [
    f"add_action('init', function () {{ if (!{CAN}) return; add_action('template_redirect', 'h'); }});\n",
    f"add_action('init', 'r');\nfunction r() {{ if ({CAN}) add_action('wp_loaded', 'h'); }}\n",
    f"if ({CAN}) {{ add_action('wp_ajax_nopriv_x', 'h'); }}\n",
    "$ok = is_super_admin();\nif ($ok) { add_action('wp_ajax_nopriv_x', 'h'); }\n",
    "if (defined('WP_CLI')) { add_action('wp_ajax_nopriv_x', 'h'); }\n",
    "if (!may()) { return; }\nadd_action('wp_ajax_nopriv_x', 'h');\n",
])
def test_a_hook_that_is_added_only_sometimes(tmp_path, code):
    result = plugin(tmp_path, code + "function h() { if (isset($_POST['v'])) " + UPDATE + " }\n")
    found = [r for r in result.routes if "action=x" in r.path or r.path in ("hook:template_redirect", "hook:wp_loaded")]
    assert [r.meta["auth"]["state"] for r in found] == ["unknown"], [r.meta["auth"]["reasons"] for r in found]
    assert finding(result, found[0].path) == "review"


@pytest.mark.parametrize("code", [
    "if (!defined('ABSPATH')) exit;\nif (is_admin()) { add_action('wp_ajax_nopriv_x', 'h'); }\n",
    "if (!class_exists('Shop')) { return; }\nif (function_exists('f')) add_action('wp_ajax_nopriv_x', 'h');\n",
    "add_action('plugins_loaded', 'r');\nfunction r() { add_action('wp_ajax_nopriv_x', 'h'); }\n",
])
def test_a_hook_that_is_added_on_every_site(tmp_path, code):
    result = plugin(tmp_path, code + "function h() { " + UPDATE + " }\n")
    assert (state(result), finding(result)) == ("unprotected", "review"), why(result)


# ---------------------------------------------------------------- speed

def test_many_registrations_of_one_handler_are_fast(tmp_path):
    code = "".join(f"add_action('wp_ajax_nopriv_a{i}', 'h');\n" for i in range(2000))
    code += "function h() {\n" + "$a = strlen($_POST['a']);\n" * 1000 + "delete_option('k');\n}\n"
    started = time.monotonic()
    result = plugin(tmp_path, code)
    assert time.monotonic() - started < 20
    assert not result.failed_parts.steps
    assert route(result, "/wp-admin/admin-ajax.php?action=a1999").meta["auth"]["state"] == "unprotected"


@pytest.mark.parametrize("code", [
    OPEN_AJAX + "function h() {\n" + "$a = $b . " * 3000 + "1;\n}\n",
    OPEN_AJAX + "function h() { " + "is_admin() || " * 3000 + "die(); }\n",
    "if ($a) {" * 500 + "add_action('wp_ajax_nopriv_x', 'h');\n" * 500 + "}" * 500 + "function h() {}\n",
    OPEN_AJAX + "function h() { g(); }\nfunction g() { " + "g2(); " * 3000 + "}\nfunction g2() { "
    + "echo 1; " * 3000 + "}\n",
])
def test_more_hostile_shapes(tmp_path, code):
    started = time.monotonic()
    result = plugin(tmp_path, code)
    assert time.monotonic() - started < 60
    assert not result.failed_parts.steps


def test_a_route_says_where_the_code_of_its_handler_is(tmp_path):
    found = route(plugin(tmp_path, handler(DELETE)))
    assert (found.source_file, found.source_start_line, found.source_end_line) == ("sample.php", 6, 8)
    lost = route(plugin(tmp_path / "b", "add_action('wp_ajax_nopriv_x', 'gone');\n"))
    assert not lost.source_file


def test_a_die_handler_that_only_a_test_case_adds(tmp_path):
    add = "class T extends WP_UnitTestCase { function test_x() { add_filter('wp_die_handler', 'f'); } }\n"
    result = plugin(tmp_path, handler(GUARD + DELETE) + add)
    assert "wp_die does" not in why(result)
