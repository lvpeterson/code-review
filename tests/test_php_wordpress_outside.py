"""WordPress: handlers of early hooks, checks through WordPress's variables or outside the handler, what the texts
say, and speed on large plugins."""
import time

import pytest

from checks.php import wordpress_tables as tables
from tests.test_php_wordpress import (AJAX, CORRELATED, DELETE, GUARD, LOGIN, finding, handler, plugin, route,
                                      severity, state, why)

REST = "/wp-json/a/v1/x"
INIT = "hook:init"


def title(result, path=AJAX):
    return next(f.title for f in result.findings if f.check_id == "AUTH-001" and f.route is not None
                and f.route.path == path)


def listed(result, path=INIT):
    return [r for r in result.routes if r.path == path]


# ---------------------------------------------------------------- A. early hooks

@pytest.mark.parametrize("code", [
    "function h() { if (filter_has_var(INPUT_GET, 'purge')) delete_option('a'); }",
    "class A { private $req; function __construct() { $this->req = $_REQUEST; add_action('init', [$this, 'h']); }\n"
    " function h() { if (isset($this->req['del'])) wp_delete_post($this->req['del']); } }\nnew A;",
    "class K { static $in; } K::$in = $_GET;\nfunction h() { delete_option(K::$in['a']); }",
    "$my_input = $_POST;\nfunction h() { global $my_input; delete_option($my_input['a']); }",
    "function h() { global $wp; delete_option($wp->query_vars['del']); }",
    "function h() { delete_option($GLOBALS['my_input']); }",
    "function h() { update_option('a', wp_get_referer()); }",
    "function h() { update_option('a', wp_get_raw_referer()); }",
    "function h() { $q = get_search_query(); delete_option($q); }",
    "function h() { delete_option(getenv('QUERY_STRING')); }",
    "add_filter('my_in', function ($v) { return $_GET['x'] ?? $v; });\n"
    "function h() { delete_option(apply_filters('my_in', '')); }",
    "function h() { register_shutdown_function('later'); }\nfunction later() { delete_option($_GET['a']); }",
    "function h() { register_shutdown_function([$this, 'later']); }",
    "function h() { ob_start('later'); }\nfunction later($out) { delete_option($_GET['a']); return $out; }",
    "function h($wp) { delete_option($wp); }",
    "$x = 1;\nfunction make() { return function () use ($x) { delete_option($x); }; }\n"
    "function h() { $f = function () use ($x) { delete_option($x); }; }",
    "function h() { static $seen; delete_option($seen); }",
    "function h() { c0(); }\n" + "".join(f"function c{i}() {{ c{i + 1}(); }}\n" for i in range(250))
    + "function c250() { delete_option($_GET['a']); }",
    "function h() { some_plugin_call(); }",
    "function h() { wp_insert_post(wp_parse_args([])); }",
    "function h() { $o = new $class(); }",
    "function h() { extract($data); delete_option($a); }",
    "function h() { delete_option(constant('X')); }",
    "function h() { register_shutdown_function(...$a); }",
    "function h() { register_shutdown_function('extract', $d); }",
])
def test_an_early_handler_is_listed_unless_it_surely_reads_nothing(tmp_path, code):
    result = plugin(tmp_path, "add_action('init', 'h');\n" + code + "\n")
    assert listed(result), result.notes


def test_a_property_in_a_handler_of_a_class(tmp_path):
    code = ("class A { private $req; function __construct() { add_action('init', [$this, 'h']); }\n"
            " function h() { delete_option($this->req); } }\nnew A;\n")
    result = plugin(tmp_path, code)
    assert state(result, INIT) == "unknown"
    assert "reads the request is not known (sample.php:6)" in why(result, INIT)


@pytest.mark.parametrize("body", [
    "register_post_type('book', ['label' => __('Books', 'd')]);",
    "register_taxonomy('genre', 'book', ['labels' => ['name' => _x('G', 'x', 'd')]]);",
    "add_shortcode('a', 'b'); add_action('wp_head', 'b'); add_filter('the_title', 'b');",
    "load_plugin_textdomain('d', false, dirname(plugin_basename(__FILE__)) . '/languages');",
    "if (is_admin()) { return; } wp_register_style('a', plugins_url('a.css', __FILE__), [], '1');",
    "$labels = ['a' => esc_html__('A', 'd')]; register_nav_menus($labels); flush_rewrite_rules();",
    "foreach (['a', 'b'] as $k => $type) { register_post_type($type); }",
    "$this->types();",
])
def test_an_ordinary_early_handler_is_not_listed(tmp_path, body):
    code = ("class A { function boot() { add_action('init', [$this, 'h']); }\n"
            f" function h() {{ {body} }}\n function types() {{ register_post_type('a'); }} }}\n(new A)->boot();\n")
    result = plugin(tmp_path, code)
    assert not listed(result), why(result, INIT)


@pytest.mark.parametrize("hook", ["parse_request", "shutdown", "plugins_loaded", "setup_theme", "after_setup_theme",
                                  "wp", "send_headers", "parse_query"])
def test_the_other_early_hooks(tmp_path, hook):
    result = plugin(tmp_path, f"add_action('{hook}', 'h');\nfunction h() {{ delete_option($_GET['a']); }}\n")
    assert finding(result, f"hook:{hook}") == "review"


def test_every_accepted_function_names_its_source():
    assert tables.REGISTERS and all(file.startswith("wp-") and file.endswith(".php")
                                    for file in tables.REGISTER_FILES)


# ---------------------------------------------------------------- C. WordPress's own variables

@pytest.mark.parametrize("name,body", [
    ("$user_ID", "global $user_ID;\nif (!$user_ID) wp_die();\n"),
    ("$user_ID", "global $user_ID;\nif ($user_ID) { delete_option('a'); }\n"),
    ("$user_level", "global $user_level;\nif ($user_level < 8) wp_die();\n"),
    ("$current_user", "global $a, $current_user;\nif (!$current_user) wp_die();\n"),
    ("$userdata", "global $userdata;\nif (empty($userdata)) return;\n"),
    ("$user_login", "global $user_login;\nif ($user_login != 'x') return;\n"),
    ("$GLOBALS['user_ID']", "if (!$GLOBALS['user_ID']) wp_die();\n"),
])
def test_a_check_through_a_variable_of_wordpress(tmp_path, name, body):
    result = plugin(tmp_path, handler(body + DELETE))
    assert (state(result), finding(result)) == ("unknown", "review")
    assert f"`{name}` of WordPress" in why(result) and "(sample.php:" in why(result)


def test_a_local_variable_of_that_name_is_no_check(tmp_path):
    result = plugin(tmp_path, handler("$user_login = 'a';\n" + DELETE))
    assert (state(result), severity(result)) == ("unprotected", "high")


# ---------------------------------------------------------------- checks outside the handler

OPEN = "add_action('wp_ajax_nopriv_x', 'h');\nfunction h() { delete_option('k'); }\n"
BLOCK = "if (!current_user_can('x')) wp_die();"


@pytest.mark.parametrize("more", [
    f"add_action('wp_ajax_nopriv_x', 'g', 1);\nfunction g() {{ {BLOCK} }}\n",
    "add_action('wp_ajax_nopriv_x', 'gone', 1);\n",
    "add_action('wp_ajax_nopriv_x', 'g', 1);\nfunction g() { if ($_GET['k'] !== 'z') die; }\n",
    "add_action('wp_ajax_nopriv_x', 'g', 1);\nfunction g() { exit; }\n",
    "add_action('wp_ajax_nopriv_' . $n, 'g', 1);\nfunction g() { wp_die(); }\n",
    f"add_action('admin_init', 'g');\nfunction g() {{ {BLOCK} }}\n",
    f"add_action('init', 'g');\nfunction g() {{ {BLOCK} }}\n",
    "add_action('init', 'g');\nfunction g() { some_plugin_call(); }\n",
    "add_action('init', 'gone');\n",
    f"add_action('plugins_loaded', 'g');\nfunction g() {{ {BLOCK} }}\n",
    f"add_action('wp_loaded', 'g');\nfunction g() {{ {BLOCK} }}\n",
])
def test_a_check_that_may_stand_elsewhere_on_the_hook(tmp_path, more):
    result = plugin(tmp_path, OPEN + more)
    found = [r for r in result.routes if r.path == AJAX and r.handler_name == "h"]
    assert [r.meta["auth"]["state"] for r in found] == ["unknown"], [r.meta["auth"]["reasons"] for r in found]
    assert "may be checked outside the handler" in found[0].meta["auth"]["reasons"][0]
    assert "sample.php:" in found[0].meta["auth"]["reasons"][0]


@pytest.mark.parametrize("more", [
    "add_action('wp_ajax_nopriv_x', 'g', 1);\nfunction g() { update_option('seen', 1); }\n",
    "add_action('wp_ajax_nopriv_x', '__return_false');\n",
    "add_action('init', 'g');\nfunction g() { register_post_type('a'); }\n",
    "add_action('init', function () { load_plugin_textdomain('d'); });\n",
    f"add_action('wp_ajax_other', 'g');\nfunction g() {{ {BLOCK} }}\n",
])
def test_what_surely_checks_nothing_elsewhere(tmp_path, more):
    result = plugin(tmp_path, OPEN + more)
    found = [r for r in result.routes if r.path == AJAX and r.handler_name == "h"]
    assert [r.meta["auth"]["state"] for r in found] == ["unprotected"], [r.meta["auth"]["reasons"] for r in found]


def rest(options="", more=""):
    return (f"register_rest_route('a/v1', '/x', ['methods' => 'POST', 'callback' => 'h', {options}"
            f"'permission_callback' => '__return_true']);\nfunction h($r) {{ {DELETE} }}\n{more}")


@pytest.mark.parametrize("options,more", [
    ("", "add_filter('rest_authentication_errors', 'g');\nfunction g($e) { return $e; }\n"),
    ("", "add_filter('rest_pre_dispatch', 'g');\nfunction g($e) { return $e; }\n"),
    ("", "add_filter('rest_request_before_callbacks', 'g');\nfunction g($e) { return $e; }\n"),
    ("", "$loader->add_filter('rest_authentication_errors', $a, 'g');\n"),
    ("'args' => ['k' => ['validate_callback' => 'g']], ", "function g($v) { return $v === 'z'; }\n"),
    ("'args' => ['k' => ['sanitize_callback' => function ($v) { return $v; }]], ", ""),
    ("'args' => ['k' => ['validate_callback' => [$this, 'g']]], ", ""),
    ("'args' => $this->args(), ", ""),
    ("'args' => ['k' => $spec], ", ""),
    ("", f"add_action('init', 'g');\nfunction g() {{ {BLOCK} }}\n"),
])
def test_a_rest_route_that_something_else_may_guard(tmp_path, options, more):
    result = plugin(tmp_path, rest(options, more))
    assert state(result, REST) == "unknown", why(result, REST)
    assert "may be checked outside the handler" in why(result, REST) and "sample.php:" in why(result, REST)


@pytest.mark.parametrize("options,more", [
    ("'args' => ['k' => ['validate_callback' => 'is_numeric', 'sanitize_callback' => 'absint', "
     "'description' => __('K', 'd'), 'required' => true]], ", ""),
    ("", f"add_action('admin_init', 'g');\nfunction g() {{ {BLOCK} }}\n"),     # REST does not run admin_init
    ("", "add_action('init', 'g');\nfunction g() { register_post_type('a'); }\n"),
])
def test_a_rest_route_that_nothing_else_guards(tmp_path, options, more):
    result = plugin(tmp_path, rest(options, more))
    assert state(result, REST) == "unprotected", why(result, REST)


# ---------------------------------------------------------------- D. what the texts say

MENU = "/wp-admin/admin.php?page=s"


@pytest.mark.parametrize("cap", ["'manage_options'", "$cap"])
def test_a_menu_page_does_not_say_that_a_subscriber_can_call_it(tmp_path, cap):
    result = plugin(tmp_path, f"add_menu_page('t', 't', {cap}, 's', 'h');\nfunction h() {{ {DELETE} }}\n")
    text = next(f.description for f in result.findings if f.route is not None and f.route.path == MENU)
    assert "subscriber" not in text and "any logged-in user" not in text
    assert "a login is needed" in text


@pytest.mark.parametrize("body", [GUARD + DELETE, "some_plugin_call();\n" + DELETE])
def test_who_can_call_is_not_said_when_it_is_not_known(tmp_path, body):
    result = plugin(tmp_path, handler(body, "wp_ajax_x"))
    assert "any logged-in user" not in why(result)
    assert "a login is needed" in why(result)


@pytest.mark.parametrize("body", [
    "echo stream_get_contents(fopen('php://input', 'r'));", "wp_mail('a@b.c', 's', $_POST['m']);",
])
def test_what_changes_nothing_is_not_called_a_change(tmp_path, body):
    result = plugin(tmp_path, handler(body))
    if "fopen" in body:                 # the XSS rule reports the echo, and this module nothing
        assert finding(result) is None
    else:
        assert title(result) == "Anyone can run this, and it writes or sends"


@pytest.mark.parametrize("mode", ["'w'", "'r+'", "$mode"])
def test_a_file_opened_to_write_is_named(tmp_path, mode):
    result = plugin(tmp_path, handler(f"fopen('/tmp/a', {mode});"))
    assert finding(result) == "review"


def test_a_real_change_keeps_its_title(tmp_path):
    assert title(plugin(tmp_path, handler(DELETE))) == "Anyone can change data through this entry point"


def test_a_second_registration_without_a_condition_is_not_hidden(tmp_path):
    code = ("if (current_user_can('x')) { add_action('wp_ajax_nopriv_x', 'h'); }\n"
            f"add_action('wp_ajax_nopriv_x', 'h');\nfunction h() {{ {DELETE} }}\n")
    result = plugin(tmp_path, code)
    assert sorted(r.meta["auth"]["state"] for r in result.routes if r.path == AJAX) == ["unknown", "unprotected"]


# ---------------------------------------------------------------- E. speed

def big(count):
    return "$a=1;" * count


SLOW = {
    "shortcodes": "".join(f"add_shortcode('a{i}', function () {{ h(); }});\n" for i in range(700))
                  + "function h() {" + big(9000) + "}\n",
    "blocks": "function r() {" + "{$a=1;add_action('wp_ajax_x','h');" * 1500 + "}" * 1500 + "}\nfunction h() {}\n",
    "closures": "".join(f"add_action('wp_ajax_a{i}', function () {{ h(); }});\n" for i in range(2000))
                + "function h() {" + big(6000) + "}\n",
    "early": "".join(f"add_action('init', function () {{ h(); }});\n" for i in range(2000))
             + "function h() {" + big(6000) + "}\n",
}


@pytest.mark.parametrize("name", SLOW)
def test_large_plugins_are_fast(tmp_path, name):
    started = time.monotonic()
    result = plugin(tmp_path, SLOW[name])
    assert time.monotonic() - started < 20
    assert not result.failed_parts.steps
    assert not [r for r in result.routes if r.meta.get("auth_state") == "protected"]


def test_what_is_beyond_the_budget_is_unknown(tmp_path):
    code = "".join(f"add_action('wp_ajax_nopriv_a{i}', function () {{ h(); }});\n" for i in range(300))
    result = plugin(tmp_path, code + "function h() {" + big(3000) + DELETE + "}\n")
    last = route(result, "/wp-admin/admin-ajax.php?action=a299")
    assert last.meta["auth"]["state"] == "unknown"
    assert "more code than is followed" in last.meta["auth"]["reasons"][0]


# ---------------------------------------------------------------- what runs the project's code at once

READS_IT = "function g($v = null) { if (isset($_GET['x'])) delete_option('a'); return $v; }\n"


def early(body, more=""):
    return f"add_action('init', 'h');\nfunction h() {{ {body} }}\n{more}"


@pytest.mark.parametrize("code", [
    early("register_widget('W');", "class W extends WP_Widget { function __construct() {"
          " if (isset($_GET['x'])) delete_option('a'); } }\n"),
    early("register_widget(W::class);", "class W extends WP_Widget { function __construct() {"
          " delete_option($_GET['x']); } }\n"),
    early("load_textdomain('d', __DIR__ . '/d.mo');"),
    early("get_option('a');", "add_filter('pre_option_a', 'g');\n" + READS_IT),
    early("get_transient('a');", "add_filter('transient_a', 'g');\n" + READS_IT),
    early("__('a', 'd');", "add_filter('gettext', 'g');\n" + READS_IT),
    early("esc_html('a');", "add_filter('esc_html', function ($v) { return $_GET['x'] ?? $v; });\n"),
    early("register_post_type('a');", "add_action('registered_post_type', 'g');\n" + READS_IT),
    early("register_rest_route('a/v1', '/y', []);", "add_action('rest_api_init', 'g');\n" + READS_IT),
    early("plugins_url('a');", "add_filter('plugins_url', 'gone');\n"),
    early("get_option('a');", "add_filter('option_' . $name, 'g');\n" + READS_IT),
    early("get_option('a');", "add_filter($name, 'g');\n" + READS_IT),
    early("get_option('a');", "add_filter('option_a', 'extract');\n"),
    early("get_option('a');", "add_filter('option_' . $name, 'gone');\n"),
    early("get_option('a');", "$loader->add_filter('option_a', $o, 'g');\n"),
])
def test_a_handler_that_makes_wordpress_run_the_projects_code(tmp_path, code):
    result = plugin(tmp_path, code)
    assert listed(result), result.notes


@pytest.mark.parametrize("code", [
    early("__('a', 'd'); get_option('a');", "add_filter('the_content', 'g');\n" + READS_IT),
    early("__('a', 'd');", "add_filter('gettext', 'g');\nfunction g($v) { return $v; }\n"),
    early("get_option('a');", "add_filter('option_a', 'trim');\n"),
    early("get_option('a');", "add_filter('option_a', 'strrev');\n"),
    early("get_option('a');", "add_filter('option_a', '__return_false');\n"),
    early("add_action('wp_head', 'b'); is_admin();", "add_filter('gettext', 'g');\n" + READS_IT),
    early("__('a', 'd');", "add_action('rest_api_init', 'g');\n" + READS_IT),
    early("__('a', 'd');", "add_filter($hook['hook'], [$hook['component'], $hook['callback']]);\n"),
])
def test_what_runs_no_code_that_reads_the_request(tmp_path, code):
    result = plugin(tmp_path, code)
    assert not listed(result), why(result, INIT)


# ---------------------------------------------------------------- the only doubt is outside the handler

ELSEWHERE_ = "add_action('init', 'gone');\n"


def test_a_change_that_only_something_outside_may_guard_is_high(tmp_path):
    result = plugin(tmp_path, OPEN + ELSEWHERE_)
    assert (state(result), finding(result), severity(result)) == ("unknown", "review", "high")
    text = next(f.description for f in result.findings if f.route is not None and f.route.path == AJAX)
    assert "no permission or login check was seen in the handler" in text
    assert "by a callback of `init` (sample.php:" in text


def test_a_rest_route_without_a_permission_callback_keeps_saying_so(tmp_path):
    code = (f"register_rest_route('a/v1', '/x', ['methods' => 'POST', 'callback' => 'h']);\n"
            f"function h($r) {{ {DELETE} }}\n" + ELSEWHERE_)
    result = plugin(tmp_path, code)
    assert (state(result, REST), severity(result, REST)) == ("unknown", "high")
    assert "there is no permission_callback" in next(
        f.description for f in result.findings if f.route is not None and f.route.path == REST)


@pytest.mark.parametrize("code,expected", [
    (handler("wp_insert_post([]);") + ELSEWHERE_, "medium"),                          # adds only
    (handler(DELETE, "wp_ajax_x") + ELSEWHERE_, "medium"),                            # a login is needed
    (handler("some_plugin_call();\n" + DELETE) + ELSEWHERE_, "medium"),               # a doubt inside
    (handler(GUARD + DELETE) + ELSEWHERE_, "low"),                                    # a check inside
])
def test_what_is_not_high(tmp_path, code, expected):
    result = plugin(tmp_path, code)
    assert severity(result) == expected


ECHO = "echo $_GET['q'];"


def correlated(result, path=AJAX):
    return [f for f in result.findings if f.title == CORRELATED and f.route is not None and f.route.path == path]


@pytest.mark.parametrize("more", [ELSEWHERE_, f"add_action('admin_init', 'g');\nfunction g() {{ {BLOCK} }}\n"])
def test_an_open_handler_with_another_finding_stays_linked(tmp_path, more):
    result = plugin(tmp_path, handler(ECHO) + more)
    found, = correlated(result)
    assert (found.severity, found.confidence) == ("medium", "REVIEW")
    assert "XSS" in found.description and "may be checked outside the handler" in found.description
    assert finding(result) == "review"


@pytest.mark.parametrize("code", [
    handler(ECHO, "wp_ajax_x") + ELSEWHERE_,
    handler(GUARD + ECHO) + ELSEWHERE_,
    handler("some_plugin_call();\n" + ECHO) + ELSEWHERE_,
    handler(ECHO + DELETE) + ELSEWHERE_,     # its own high finding, as for an unprotected route
])
def test_no_link_where_more_than_the_outside_is_in_doubt(tmp_path, code):
    assert not correlated(plugin(tmp_path, code))


def test_the_texts_say_that_wordpress_own_escaping_is_not_known(tmp_path):
    result = plugin(tmp_path, handler("global $wpdb;\n"
                                      "$wpdb->query($wpdb->prepare('DELETE FROM t WHERE id = %d', $_GET['id']));"))
    note = " ".join(result.notes)
    assert "$wpdb->prepare()" in note and "stays reported" in note
    assert "get_results()" in note
    text = next(f.description for f in result.findings if f.check_id == "LANG-COV-001")
    assert "The routes of WordPress were listed" in text and "none is called protected" in text


@pytest.mark.parametrize("handler_", ["function () { register_widget('W'); }", "'h'"])
def test_a_widget_that_acts_on_the_request_when_it_is_made(tmp_path, handler_):
    result = plugin(tmp_path, f"add_action('widgets_init', {handler_});\nfunction h() {{ register_widget(W::class); }}\n"
                              "class W extends WP_Widget { function __construct() {"
                              " if (isset($_POST['x'])) update_option('a', $_POST['x']); } }\n")
    path = "hook:widgets_init"
    assert state(result, path) == "unknown" and finding(result, path) == "review"


def test_a_widgets_init_handler_that_surely_does_not_read_the_request_is_left_out(tmp_path):
    result = plugin(tmp_path, "add_action('widgets_init', function () { register_sidebar(['id' => 'a']); });\n")
    assert not [r for r in result.routes if r.path == "hook:widgets_init"]
