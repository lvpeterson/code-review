"""WordPress entry points and who can reach them. The dangerous twins of every proof come first."""
import time
from pathlib import Path

import pytest

from languages.php.analyzers import PhpCodeAnalyzer

FIXTURES = Path(__file__).parent / "fixtures" / "php"
HEADER = "<?php\n/**\n * Plugin Name: Sample\n */\n"
AJAX = "/wp-admin/admin-ajax.php?action=x"


def scan(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return PhpCodeAnalyzer(root).analyze()


def plugin(root, code, **more):
    return scan(root, {"sample.php": HEADER + code, **more})


def route(result, path=AJAX):
    found = [r for r in result.routes if r.path == path]
    assert len(found) == 1, [r.path for r in result.routes]
    return found[0]


def state(result, path=AJAX):
    return route(result, path).meta["auth"]["state"]


def why(result, path=AJAX):
    return route(result, path).meta["auth"]["reasons"][0]


# said by the shared rule of the frameworks about an open route that holds a finding of another rule
CORRELATED = "Open route that leads to another finding"


def finding(result, path=AJAX):
    """"review" or None: nothing of this module is ever certain."""
    found = [f for f in result.findings if f.check_id == "AUTH-001" and f.route is not None and f.route.path == path
             and f.title != CORRELATED]
    assert len(found) <= 1
    if not found:
        return None
    assert found[0].confidence == "REVIEW"
    return "review"


def severity(result, path=AJAX):
    return next(f.severity for f in result.findings if f.check_id == "AUTH-001" and f.route is not None
                and f.route.path == path)


UNPROVEN = "that it holds for every way in was not proven"
LOGIN = "a login is needed by WordPress for this hook: any logged-in user"


def checked(result, path=AJAX, check="current_user_can('manage_options')"):
    """A check that is seen: unknown, named with its place, for review."""
    assert state(result, path) == "unknown", why(result, path)
    said = why(result, path)
    assert f"`{check}` is checked (sample.php:" in said and UNPROVEN in said, said
    assert finding(result, path) == "review"


def handler(body, hook="wp_ajax_nopriv_x"):
    return f"add_action('{hook}', 'h');\nfunction h() {{\n{body}\n}}\n"


DELETE = "delete_option('k');"
GUARD = "if (!current_user_can('manage_options')) { wp_die(); }\n"

# none of these may be taken for no check, or for a certain one
TWINS = {
    "result ignored": "current_user_can('manage_options');\n" + DELETE,
    "false branch does not leave": "if (!current_user_can('manage_options')) { echo 'no'; }\n" + DELETE,
    "after the change": DELETE + "\n" + GUARD,
    "computed capability": "if (!current_user_can($_POST['cap'])) { wp_die(); }\n" + DELETE,
    "everyone has it": "if (!current_user_can('exist')) { wp_die(); }\n" + DELETE,
    "only a nonce": "check_ajax_referer('x');\n" + DELETE,
    "is_admin only": "if (!is_admin()) { wp_die(); }\n" + DELETE,
    "stored in a variable": "$ok = current_user_can('manage_options');\n" + DELETE,
    "leaves only sometimes": "if (!current_user_can('manage_options') && isset($_GET['a'])) { wp_die(); }\n" + DELETE,
    "nested": "if (isset($_GET['a'])) { if (!current_user_can('manage_options')) { wp_die(); } }\n" + DELETE,
    "elseif": "if (!current_user_can('manage_options')) { wp_die(); } elseif (isset($_GET['a'])) { echo 1; }\n"
              + DELETE,
    "another test first": "if (!isset($_POST['a'])) { wp_die(); }\n" + GUARD + DELETE,
    "with another test": "if (!isset($_POST['a']) || !current_user_can('manage_options')) { wp_die(); }\n" + DELETE,
    "compared with false": "if (false === current_user_can('manage_options')) { wp_die(); }\n" + DELETE,
    "negated wrong way": "if (current_user_can('manage_options')) { wp_die(); }\n" + DELETE,
    "more after the positive if": "if (current_user_can('manage_options')) { echo 1; }\n" + DELETE,
    "change in the denial": "if (!current_user_can('manage_options')) { delete_option('k'); wp_die(); }",
    "change in the condition": "if (!(delete_option('k') && current_user_can('manage_options'))) { wp_die(); }",
    "in a try": "try { if (!current_user_can('manage_options')) { throw new Exception(); } } catch (Exception $e) {}\n"
                + DELETE,
}


@pytest.mark.parametrize("name", TWINS)
def test_twins_are_never_protected_and_stay_reported(tmp_path, name):
    result = plugin(tmp_path, handler(TWINS[name]))
    assert state(result) != "protected", why(result)
    assert finding(result) is not None


@pytest.mark.parametrize("name", TWINS)
def test_twins_need_no_permission_when_a_login_is_required(tmp_path, name):
    result = plugin(tmp_path, handler(TWINS[name], "wp_ajax_x"))
    assert route(result).auth_decorators == []
    assert finding(result) == "review"
    assert "a login is needed by WordPress" in why(result)


@pytest.mark.parametrize("name", ["result ignored", "only a nonce", "is_admin only"])
def test_what_is_no_check_at_all_is_high_for_visitors(tmp_path, name):
    result = plugin(tmp_path, handler(TWINS[name]))
    assert (state(result), finding(result), severity(result)) == ("unprotected", "review", "high")
    text = next(f.description for f in result.findings if f.route is not None and f.route.path == AJAX)
    assert "no permission check was found on the way to it; confirm that anyone may do this" in text


def test_a_nonce_is_named_and_is_no_permission(tmp_path):
    result = plugin(tmp_path, handler(TWINS["only a nonce"]))
    assert "nonce" in why(result)


def test_a_project_function_named_current_user_can_is_read_like_any_other(tmp_path):
    result = plugin(tmp_path, handler(GUARD + DELETE) + "function current_user_can($c) { return true; }\n")
    assert state(result) == "unknown"
    assert "is checked" not in why(result)


def test_a_project_function_named_wp_die_does_not_end_the_request(tmp_path):
    result = plugin(tmp_path, handler(GUARD + DELETE) + "function wp_die() { echo 'no'; }\n")
    assert state(result) != "protected"
    assert finding(result) is not None


# what an earlier version of this module took for proof: none of it may read as protected
FORMS = {
    "wp_die": GUARD,
    "wp_send_json_error": "if (!current_user_can('manage_options')) { wp_send_json_error(); }\n",
    "die": "if (!current_user_can('manage_options')) { die(); }\n",
    "exit": "if (!current_user_can('manage_options')) { exit; }\n",
    "return": "if (!current_user_can('manage_options')) { return; }\n",
    "or": "current_user_can('manage_options') || wp_die();\n",
    "after a nonce": "check_ajax_referer('x');\n" + GUARD,
    "a helper": "if (!may()) { wp_die(); }\n",
    "a guard function": "guard();\n",
}
HELPERS = ("function may() { return current_user_can('manage_options'); }\n"
           "function guard() { if (!current_user_can('manage_options')) { wp_die(); } }\n")
WHOLE = [
    "if (current_user_can('manage_options')) { delete_option('k'); }",
    "if (current_user_can('manage_options')) { delete_option('k'); } else { wp_die(); }",
    "if (current_user_can('manage_options')) { delete_option('k'); }\nwp_die();",
]


@pytest.mark.parametrize("name", FORMS)
def test_a_permission_check_is_named_and_not_taken_for_proof(tmp_path, name):
    result = plugin(tmp_path, handler(FORMS[name] + DELETE) + HELPERS)
    checked(result)
    assert severity(result) == ("medium" if name == "a helper" else "low")


@pytest.mark.parametrize("body", WHOLE)
def test_work_inside_a_permission_check(tmp_path, body):
    checked(plugin(tmp_path, handler(body)))


@pytest.mark.parametrize("body", [
    DELETE + "\n" + GUARD, "if (isset($_GET['a'])) { delete_option('k'); }\n" + GUARD,
    "if (!current_user_can('manage_options')) { delete_option('k'); wp_die(); }", "guard2();\n" + DELETE,
])
def test_a_check_that_is_not_the_first_thing_stays_medium(tmp_path, body):
    code = handler(body) + "function guard2() { delete_option('a'); if (!current_user_can('x')) { wp_die(); } }\n"
    assert severity(plugin(tmp_path, code)) == "medium"


def test_no_entry_point_is_ever_protected(tmp_path):
    code = [handler(FORMS[n] + DELETE, hook).replace("function h(", f"function h{i}(").replace("'h')", f"'h{i}')")
            .replace("_x'", f"_x{i}'")
            for i, (n, hook) in enumerate((n, h) for n in FORMS for h in ("wp_ajax_x", "wp_ajax_nopriv_x"))]
    code.append("add_action('wp_ajax_bare', 'bare');\nfunction bare() { delete_option('k'); }\n")
    for i, callback in enumerate(["'__return_false'", "'is_user_logged_in'", "'may'",
                                  "function () { return current_user_can('x'); }",
                                  "function () { return is_user_logged_in(); }"]):
        code.append(f"register_rest_route('a/v1', '/{i}', "
                    f"['callback' => 'bare', 'permission_callback' => {callback}]);\n")
    code.append("add_menu_page('t', 'm', 'manage_options', 's', 'bare');\n"
                "add_options_page('t', 'm', 'read', 'r', 'bare');\n")
    result = plugin(tmp_path, "".join(code) + HELPERS)
    states = [r.meta["auth"]["state"] for r in result.routes]
    assert len(states) >= 25 and set(states) <= {"unknown", "unprotected"}, states
    assert all(not r.auth_decorators and r.meta["auth_state"] != "protected" for r in result.routes)


@pytest.mark.parametrize("helper", [
    "function guard() { if (!current_user_can('x')) { return; } }",
    "function guard() { if (isset($_GET['a'])) { return; } if (!current_user_can('x')) { wp_die(); } }",
    "function guard() { if (current_user_can('x')) { echo 1; } }",
    "function guard() { return current_user_can('x'); }",
])
def test_a_helper_that_goes_back_to_the_handler_protects_nothing(tmp_path, helper):
    result = plugin(tmp_path, handler("guard();\n" + DELETE) + helper)
    assert state(result) == "unknown", why(result)
    assert finding(result) is not None


def test_a_login_check_is_named(tmp_path):
    result = plugin(tmp_path, handler("if (!is_user_logged_in()) { wp_die(); }\n" + DELETE))
    checked(result, check="is_user_logged_in()")


@pytest.mark.parametrize("capability", ["read", "level_0", "0", "subscriber"])
def test_what_every_user_has_is_named_too(tmp_path, capability):
    result = plugin(tmp_path, handler(f"if (!current_user_can('{capability}')) {{ wp_die(); }}\n" + DELETE))
    checked(result, check=f"current_user_can('{capability}')")
    assert severity(result) == "medium"


def test_wp_ajax_alone_is_any_subscriber(tmp_path):
    result = plugin(tmp_path, handler(DELETE, "wp_ajax_x"))
    assert (state(result), finding(result)) == ("unprotected", "review")
    assert why(result) == f"{LOGIN} (a subscriber too) can call it; no permission check was seen"


def test_a_nopriv_twin_is_judged_on_its_own(tmp_path):
    code = "add_action('wp_ajax_x', 'h');\nadd_action('wp_ajax_nopriv_x', 'h');\nfunction h() { delete_option('k'); }\n"
    result = plugin(tmp_path, code)
    found = sorted((LOGIN in r.meta["auth"]["reasons"][0], r.meta["auth"]["state"]) 
                   for r in result.routes if "action=" in r.path)
    assert found == [(False, "unprotected"), (True, "unprotected")]
    assert sorted(f.severity for f in result.findings if f.check_id == "AUTH-001" and f.route is not None
                  and "action=" in f.route.path) == ["high", "medium"]


def test_an_open_handler_that_only_reads_is_counted_not_reported(tmp_path):
    result = plugin(tmp_path, handler("wp_send_json_success(get_option('k'));"))
    assert (state(result), finding(result)) == ("unprotected", None)
    assert any("1 of those without a permission check have no finding" in n for n in result.notes)


def test_adding_a_record_is_for_review(tmp_path):
    result = plugin(tmp_path, handler("wp_insert_post(['post_title' => $_POST['t']]);"))
    assert (state(result), finding(result)) == ("unprotected", "review")


@pytest.mark.parametrize("body,expected", [
    ("global $wpdb; $wpdb->delete($wpdb->posts, ['ID' => 1]);", "review"),
    ("global $wpdb; $wpdb->query($wpdb->prepare('UPDATE t SET a = %d', 1));", "review"),
    ("global $wpdb; $wpdb->query($sql);", "review"),
    ("global $wpdb; $wpdb->insert('t', []);", "review"),
    ("global $wpdb; echo $wpdb->get_var('SELECT 1');", None),
    ("array_map('wp_delete_post', (array) $_POST['ids']);", "review"),
    ("$this_is = 1; some_library_call();", "review"),
    ("$o->save();", "review"),
    ("if ($_POST['key'] !== get_option('secret')) { wp_die(); }\ndelete_option('k');", "review"),
    ("$ok = $_GET['key'] === $key;\nif (!$ok) { wp_die(); }\ndelete_option('k');", "review"),
    ("if (!user_can(1, 'x')) { wp_die(); }\ndelete_option('k');", "review"),
])
def test_what_an_open_handler_does(tmp_path, body, expected):
    assert finding(plugin(tmp_path, handler(body))) == expected


@pytest.mark.parametrize("callback", [
    "'h'", "function () { delete_option('k'); }", "fn() => delete_option('k')", "'C::m'", "['C', 'm']",
    "[C::class, 'm']", "[new C(), 'm']", "array($c, 'm')", "[C::class, 'm'](...)", "h(...)", "__NAMESPACE__ . 'h'",
])
def test_callback_forms(tmp_path, callback):
    code = (f"$c = new C();\nadd_action('wp_ajax_nopriv_x', {callback});\nfunction h() {{ delete_option('k'); }}\n"
            "class C { public static function m() { delete_option('k'); } }\n")
    result = plugin(tmp_path, code)
    assert (state(result), finding(result)) == ("unprotected", "review"), why(result)


@pytest.mark.parametrize("callback", ["$handler", "'gone'", "[$thing, 'm']", "'prefix_' . $name", "make()"])
def test_a_callback_that_is_not_found_is_unknown(tmp_path, callback):
    result = plugin(tmp_path, f"add_action('wp_ajax_x', {callback});\n")
    assert (state(result), finding(result)) == ("unknown", "review")
    assert any("code was not found" in n for n in result.notes)


def test_a_computed_hook_name_is_unknown_or_counted(tmp_path):
    result = plugin(tmp_path, "add_action('wp_ajax_' . $name, 'h');\nadd_action($hook, 'h');\nfunction h() {}\n")
    assert state(result, "/wp-admin/admin-ajax.php?action=*") == "unknown"
    assert any("may be missing (1): sample.php:6" in n for n in result.notes)


def test_a_wrapper_that_was_not_read_is_unknown(tmp_path):
    result = plugin(tmp_path, "$loader->add_action('wp_ajax_x', $admin, 'save');\n")
    assert (state(result), finding(result)) == ("unknown", "review")


@pytest.mark.parametrize("hook", ["admin_init", "init", "template_redirect", "wp_loaded"])
def test_early_hooks_that_read_the_request(tmp_path, hook):
    code = (f"add_action('{hook}', 'h');\nfunction h() {{ save(); }}\n"
            "function save() { if (isset($_GET['a'])) { update_option('k', $_GET['a']); } }\n")
    result = plugin(tmp_path, code)
    assert (state(result, f"hook:{hook}"), finding(result, f"hook:{hook}")) == ("unprotected", "review")


def test_an_early_hook_that_reads_nothing_is_not_listed(tmp_path):
    result = plugin(tmp_path, "add_action('init', 'h');\nfunction h() { register_post_type('k'); }\n")
    assert not [r for r in result.routes if r.path.startswith("hook:")]
    # a function that does more than register is not known to read nothing
    result = plugin(tmp_path / "b", "add_action('init', 'h');\nfunction h() { update_option('k', 1); }\n")
    assert state(result, "hook:init") == "unknown"


def rest(permission, body="delete_option('k');", extra=""):
    line = f"'permission_callback' => {permission}," if permission else ""
    return (f"register_rest_route('a/v1', '/x', ['methods' => 'POST', 'callback' => 'h', {line}]);\n"
            f"function h($request) {{ {body} }}\n{extra}")


REST = "/wp-json/a/v1/x"


@pytest.mark.parametrize("permission,extra", [
    ("", ""), ("'__return_true'", ""), ("null", ""),
    ("function () { return true; }", ""),
    ("'may'", "function may() { return true; }\n"),
    ("function ($r) { return wp_verify_nonce($r['n']); }", ""),
    ("function () { return 0; }", ""),
])
def test_rest_open(tmp_path, permission, extra):
    result = plugin(tmp_path, rest(permission, extra=extra))
    assert (state(result, REST), finding(result, REST)) == ("unprotected", "review"), why(result, REST)


@pytest.mark.parametrize("permission", [
    "function () { current_user_can('x'); return true; }",
    "function () { return is_admin(); }",
    "function () { if (is_ok()) { return true; } return current_user_can('x'); }",
    "function () { return current_user_can('x') || is_ok(); }",
    "function ($r) { return current_user_can($r['cap']); }",
    "function () { $ok = current_user_can('x'); return true; }",
    "function () { if (!current_user_can('x')) { return 0; } return true; }",
    "'gone'",
    "$permission",
])
def test_rest_not_proven(tmp_path, permission):
    result = plugin(tmp_path, rest(permission))
    assert (state(result, REST), finding(result, REST)) == ("unknown", "review"), why(result, REST)


@pytest.mark.parametrize("permission,check", [
    ("function () { return current_user_can('x'); }", "current_user_can('x')"),
    ("fn() => current_user_can('x')", "current_user_can('x')"),
    ("function () { if (!current_user_can('x')) { return new WP_Error('no'); } return true; }",
     "current_user_can('x')"),
    ("function () { if (current_user_can('x')) { return true; } return false; }", "current_user_can('x')"),
    ("function () { return current_user_can('x') ? true : new WP_Error('no'); }", "current_user_can('x')"),
    ("function () { return is_user_logged_in(); }", "is_user_logged_in()"),
])
def test_rest_with_a_check(tmp_path, permission, check):
    result = plugin(tmp_path, rest(permission))
    checked(result, REST, check)
    assert severity(result, REST) == ("low" if "current" in check else "medium")


@pytest.mark.parametrize("permission,said", [
    ("'is_user_logged_in'", "`is_user_logged_in` is the permission_callback"), ("'__return_false'", "always refuses"),
])
def test_rest_callbacks_of_wordpress(tmp_path, permission, said):
    result = plugin(tmp_path, rest(permission))
    assert (state(result, REST), finding(result, REST)) == ("unknown", "review")
    assert said in why(result, REST)


@pytest.mark.parametrize("methods,expected", [
    ("WP_REST_Server::READABLE", ["GET"]), ("WP_REST_Server::CREATABLE", ["POST"]),
    ("\\WP_REST_Server::EDITABLE", ["POST", "PUT", "PATCH"]), ("WP_REST_Server::DELETABLE", ["DELETE"]),
    ("WP_REST_Server::ALLMETHODS", ["GET", "POST", "PUT", "PATCH", "DELETE"]), ("'GET, POST'", ["GET", "POST"]),
    ("['PUT', 'DELETE']", ["PUT", "DELETE"]), ("$verbs", ["GET", "POST", "PUT", "PATCH", "DELETE"]),
])
def test_rest_methods(tmp_path, methods, expected):
    code = f"register_rest_route('a/v1', '/x', ['methods' => {methods}, 'callback' => 'h'], true);\nfunction h() {{}}\n"
    result = plugin(tmp_path, code)
    assert route(result, REST).methods == expected
    assert "overrides" in why(result, REST)


@pytest.mark.parametrize("args", ["$args", "array_merge($a, $b)", "['callback' => 'h', ...$more]", "[$one]"])
def test_rest_arguments_that_are_not_written_out(tmp_path, args):
    result = plugin(tmp_path, f"register_rest_route('a/v1', '/x', {args});\nfunction h() {{}}\n")
    assert state(result, REST) == "unknown"


def test_a_shared_permission_outside_the_endpoints_does_not_count(tmp_path):
    code = ("register_rest_route('a/v1', '/x', ['permission_callback' => 'is_user_logged_in', "
            "['methods' => 'POST', 'callback' => 'h']]);\nfunction h() { delete_option('k'); }\n")
    assert state(plugin(tmp_path, code), REST) == "unprotected"


@pytest.mark.parametrize("call", [
    "add_menu_page('t', 'm', {cap}, 'slug', 'h');",
    "add_submenu_page('p', 't', 'm', {cap}, 'slug', 'h');",
    "add_options_page('t', 'm', {cap}, 'slug', 'h');",
])
def test_menu_pages(tmp_path, call):
    code = "function h() { delete_option('k'); }\n"
    path = "/wp-admin/admin.php?page=slug"
    result = plugin(tmp_path / "a", call.format(cap="'manage_options'") + "\n" + code)
    assert (state(result, path), finding(result, path), severity(result, path)) == ("unknown", "review", "low")
    assert "the capability `manage_options` of the admin page is checked (sample.php:5)" in why(result, path)
    result = plugin(tmp_path / "b", call.format(cap="'read'") + "\n" + code)
    assert (state(result, path), finding(result, path)) == ("unprotected", "review")
    assert LOGIN in why(result, path)
    result = plugin(tmp_path / "c", call.format(cap="$cap") + "\n" + code)
    assert (state(result, path), finding(result, path)) == ("unknown", "review")
    assert "the capability of the page is computed" in why(result, path)


def test_the_menu_capability_is_only_for_the_page(tmp_path):
    code = ("add_menu_page('t', 'm', 'manage_options', 'slug', 'h');\nadd_action('wp_ajax_nopriv_x', 'h');\n"
            "function h() { delete_option('k'); }\n")
    assert (state(plugin(tmp_path, code)), finding(plugin(tmp_path, code))) == ("unprotected", "review")


def test_shortcodes_and_blocks(tmp_path):
    code = ("add_shortcode('tag', 'h');\nregister_block_type('a/b', ['render_callback' => 'h']);\n"
            "register_block_type(__DIR__ . '/block');\nfunction h() { delete_option('k'); }\n")
    result = plugin(tmp_path, code)
    assert finding(result, "shortcode:[tag]") == "review"
    assert finding(result, "block:a/b") == "review"
    assert any("block.json" in n for n in result.notes)


@pytest.mark.parametrize("files", [
    {"a.php": "<?php\nadd_action('wp_ajax_x', 'h');\nfunction h() {}\n"},
    {"style.css": "/*\nTheme Name: Plain\n*/\n", "functions.php": "<?php\nfunction h() {}\n"},
    {"a.php": HEADER},
])
def test_signs_of_wordpress(tmp_path, files):
    assert any("WordPress entry points" in n for n in scan(tmp_path, files).notes)


@pytest.mark.parametrize("code", [
    "<?php\necho 'a';\n",
    "<?php\nfunction add_action($a, $b) {}\nadd_action('boot', 'h');\n",
])
def test_no_sign_of_wordpress(tmp_path, code):
    assert not any("WordPress entry points" in n for n in scan(tmp_path, {"a.php": code}).notes)


def test_wordpress_itself_is_not_listed(tmp_path):
    result = scan(tmp_path, {
        "wp-load.php": "<?php\n",
        "wp-includes/version.php": "<?php\n$wp_version = '1';\n",
        "wp-includes/plugin.php": "<?php\nfunction add_action($h, $c) {}\n",
        "wp-includes/pluggable.php": "<?php\nif (!function_exists('wp_die')) { function wp_die() {} }\n"
                                     "function current_user_can($c) { return false; }\n"
                                     "add_action('wp_ajax_core', 'current_user_can');\n",
        "wp-content/plugins/s/s.php": HEADER + handler(GUARD + DELETE),
    })
    assert [r.path for r in result.routes if "action=" in r.path] == [AJAX]
    assert state(result) == "unknown"
    assert "`current_user_can('manage_options')` is checked (wp-content/plugins/s/s.php:" in why(result)
    assert any("WordPress itself is in the folder" in n for n in result.notes)


def test_the_sample_plugin(tmp_path):
    result = PhpCodeAnalyzer(FIXTURES / "wordpress_plugin").analyze()
    found = {(f.route.path, f.route.methods[0], f.route.meta["auth_state"], f.severity) for f in result.findings
             if f.check_id == "AUTH-001" and f.route is not None and not f.route.path.endswith(".php")
             and f.title != CORRELATED}
    assert found == {
        ("/wp-admin/admin-ajax.php?action=shelf_clear", "GET", "unprotected", "high"),
        ("/wp-admin/admin-ajax.php?action=shelf_title", "GET", "unprotected", "medium"),
        ("hook:admin_init", "GET", "unprotected", "high"),
        ("/wp-json/shelf/v1/notes/(?P<id>\\d+)", "DELETE", "unprotected", "high"),
        ("/wp-admin/admin.php?page=shelf", "GET", "unprotected", "medium"),
    }
    assert all(f.confidence == "REVIEW" for f in result.findings if f.check_id == "AUTH-001")


def test_the_fixed_sample_plugin():
    result = PhpCodeAnalyzer(FIXTURES / "wordpress_plugin_fixed").analyze()
    found = [f for f in result.findings if f.check_id == "AUTH-001" and f.route is not None
             and not f.route.path.endswith(".php")]
    # every check is named and left to be reviewed: nothing is certain
    assert found and all(f.confidence == "REVIEW" for f in found), found


@pytest.mark.parametrize("code", [
    handler("if (" + " && ".join(["$a"] * 4000) + ") { wp_die(); }\n" + DELETE),
    handler("if (" + "!" * 3000 + "current_user_can('x')) { wp_die(); }\n" + DELETE),
    handler("if ($a) { echo 1; }\n" * 4000 + DELETE),
    handler("if (current_user_can('x')) { echo 1; }\n" * 4000 + DELETE),
    handler("current_user_can('x');\n" * 20000 + DELETE),
    "add_action('wp_ajax_nopriv_x', 'h');\n" * 3000 + "function h() { delete_option('k'); }\n",
    "register_rest_route('a/v1', '/x', " + "[" * 500 + "]" * 500 + ");\n",
])
def test_hostile_input_is_bounded(tmp_path, code):
    started = time.monotonic()
    result = plugin(tmp_path, code)
    assert time.monotonic() - started < 60
    assert not result.failed_parts.steps


def test_an_answer_before_the_check_is_not_protected(tmp_path):
    body = "if (isset($_GET['a'])) { wp_send_json_success(get_option('secret')); }\n" + GUARD + DELETE
    assert state(plugin(tmp_path, handler(body))) == "unknown"


@pytest.mark.parametrize("body", [
    "$id = get_current_user_id();\nif (!$id) { wp_die(); }\n",
    "$u = wp_get_current_user();\nif (!$u->ID) { die; }\n",
    "if (!get_current_user_id()) { die(); }\n",
    "if ($_POST['token'] != 'f81d4fae7dec') { die; }\n",
    "if (md5($_POST['p']) != $stored) { exit; }\n",
])
def test_a_check_that_is_not_understood_is_not_called_certain(tmp_path, body):
    result = plugin(tmp_path, handler(body + DELETE))
    assert (state(result), finding(result)) == ("unknown", "review")


def test_a_callback_that_does_nothing_is_not_unknown(tmp_path):
    code = "add_action('wp_ajax_nopriv_x', '__return_false');\nadd_action('init', '__return_false');\n"
    result = plugin(tmp_path, code)
    assert [r.path for r in result.routes if r.path.startswith("hook:")] == []
    assert (state(result), finding(result)) == ("unprotected", None)


@pytest.mark.parametrize("code", [
    handler("if ($a) {" * 600 + DELETE + "}" * 600),
    handler("$x = " + "$_GET['a'] == " * 3000 + "$b;\n" + DELETE),
    handler("stop();\n" * 5000 + DELETE) + "function stop() {" + " echo 1;" * 5000 + " }\n",
])
def test_more_hostile_input_is_bounded(tmp_path, code):
    started = time.monotonic()
    result = plugin(tmp_path, code)
    assert time.monotonic() - started < 60
    assert not result.failed_parts.steps
    assert state(result) != "protected"


@pytest.mark.parametrize("name", [r"__NAMESPACE__ . '\\h'", r"'P\h'", r'"P\\h"', r"__NAMESPACE__ . '\h'"])
def test_namespaced_callback_names(tmp_path, name):
    code = f"namespace P;\nadd_action('wp_ajax_nopriv_x', {name});\nfunction h() {{ delete_option('k'); }}\n"
    result = plugin(tmp_path, code)
    assert (state(result), finding(result)) == ("unprotected", "review"), why(result)


@pytest.mark.parametrize("body", [
    "if (!current_user_can('x')) die;", "if (!current_user_can('x')): wp_die('no', 403); endif;",
    "if (!\\current_user_can('x')) { wp_die(); }",
])
def test_other_ways_to_write_the_check(tmp_path, body):
    result = plugin(tmp_path, handler(body + "\n" + DELETE))
    checked(result, check="current_user_can('x')" if "\\current" not in body else "\\current_user_can('x')")
    assert severity(result) == "low"
