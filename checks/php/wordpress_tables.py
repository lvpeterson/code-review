"""What the WordPress checks know by name: what changes stored data, what only reads, and what proves nothing.

A name counts only when the call is not one of the project's own functions. A name that is in no list is unknown.
"""
from __future__ import annotations

import re

# updates or deletes a record that exists: an open handler that does this is a certain finding
CHANGES = frozenset("""
    update_option delete_option update_site_option delete_site_option update_network_option delete_network_option
    wp_update_post wp_delete_post wp_trash_post wp_publish_post wp_delete_attachment update_post_meta delete_post_meta
    delete_post_meta_by_key update_user_meta delete_user_meta update_user_option delete_user_option wp_update_user
    wp_delete_user wpmu_delete_user wp_set_password reset_password wp_update_comment wp_delete_comment wp_trash_comment
    wp_set_comment_status wp_update_term wp_delete_term wp_delete_category update_term_meta delete_term_meta
    update_comment_meta delete_comment_meta wp_delete_nav_menu add_role remove_role activate_plugin deactivate_plugins
    switch_theme""".split())
# adds, sends or writes: for review
ADDS = frozenset("""
    add_option add_site_option add_post_meta add_user_meta add_term_meta add_comment_meta wp_insert_post
    wp_insert_attachment wp_insert_user wp_create_user register_new_user wp_insert_comment wp_new_comment
    wp_insert_term wp_set_object_terms wp_set_post_terms wp_handle_upload wp_handle_sideload media_handle_upload
    media_handle_sideload download_url set_transient delete_transient set_site_transient delete_site_transient wp_mail
    wp_remote_post wp_remote_request wp_safe_remote_post wp_safe_remote_request wp_schedule_event
    wp_schedule_single_event wp_clear_scheduled_hook wp_set_auth_cookie wp_set_current_user wp_signon""".split())
# PHP's own functions that write, send or run something
PHP_ADDS = frozenset("""
    file_put_contents fopen fwrite fputs fputcsv ftruncate unlink rmdir mkdir rename copy move_uploaded_file touch chmod
    mail mb_send_mail exec system shell_exec passthru proc_open popen curl_exec""".split())
# and those that run what cannot be read, or make variables from what they are given
PHP_UNKNOWN = frozenset("eval assert extract parse_str call_user_func call_user_func_array create_function".split())

IDENTITY = frozenset("get_current_user_id wp_get_current_user get_userdata get_user_by wp_get_session_token".split())
NONCES = frozenset({"check_ajax_referer", "check_admin_referer", "wp_verify_nonce"})
# end the request
LEAVES = frozenset({"wp_die", "wp_send_json", "wp_send_json_success", "wp_send_json_error"})
# only print or prepare the page; allowed as a statement of its own
PRINTS = frozenset("""
    _e _ex printf print_r var_dump wp_nonce_field settings_fields do_settings_sections submit_button settings_errors
    add_settings_error wp_enqueue_script wp_enqueue_style wp_register_script wp_register_style wp_localize_script
    wp_add_inline_script wp_add_inline_style load_plugin_textdomain wp_reset_postdata wp_reset_query status_header
    nocache_headers header headers_sent ob_start ob_get_clean ob_end_clean ob_end_flush add_action add_filter
    add_shortcode register_setting add_settings_section add_settings_field selected checked disabled wp_editor
    wp_dropdown_pages wp_dropdown_categories wp_redirect wp_safe_redirect wp_nonce_url error_log""".split())
PRINT_PREFIXES = ("esc_", "the_")
# only read or compute; allowed where the value is used
READS = frozenset("""
    absint wp_unslash wp_kses wp_kses_post wp_parse_args wp_parse_str wp_json_encode wp_strip_all_tags shortcode_atts
    do_shortcode apply_filters home_url admin_url site_url rest_url plugins_url content_url includes_url
    plugin_dir_url plugin_dir_path plugin_basename wp_upload_dir wp_create_nonce wp_nonce_url current_time wp_date
    date_i18n number_format_i18n wp_rand wp_generate_password wp_generate_uuid4 add_query_arg remove_query_arg
    wp_list_pluck trailingslashit untrailingslashit wp_trim_words paginate_links selected checked disabled
    post_type_exists taxonomy_exists term_exists username_exists email_exists post_exists shortcode_exists
    wp_doing_ajax wp_doing_cron wp_attachment_is_image url_to_postid count_users wp_count_posts""".split())
READ_PREFIXES = ("get_", "is_", "has_", "the_", "wp_get_", "esc_", "sanitize_", "__", "_n", "_x", "rest_sanitize_",
                 "rest_validate_")
# in the condition of an `if`: what only asks about the request or whether something exists
ASKS = frozenset("""
    isset empty defined is_admin is_numeric is_int is_string is_array is_bool is_null is_email is_wp_error strlen count
    trim absint intval wp_unslash wp_doing_ajax wp_doing_cron get_option get_post get_post_meta get_transient
    post_exists get_current_screen function_exists class_exists interface_exists method_exists version_compare
    is_multisite is_network_admin is_blog_admin is_plugin_active extension_loaded""".split()) | NONCES
# classes of WordPress whose objects only hold and read
CLASSES = frozenset("wp_query wp_user_query wp_term_query wp_error wp_rest_response datetime datetimeimmutable".split())
# looked up with what the client sends, it may be a token: then the answer decides who goes on
LOOKUPS = frozenset("get_option get_post_meta get_transient".split())
# constants that say how WordPress was entered from the web
WEB_CONSTANTS = frozenset("ABSPATH WPINC DOING_AJAX DOING_AUTOSAVE DOING_CRON REST_REQUEST WP_ADMIN".split())
# of the request object that a REST handler is given
REQUEST_METHODS = frozenset("""
    get_param get_params get_json_params get_body get_body_params get_query_params get_url_params get_file_params
    get_header get_method""".split())
# every user that is logged in has these: a login, no permission
# (wp-admin/includes/schema.php gives the subscriber role `read` and `level_0` and nothing else; link: wordpress.py)
WEAK_CAPABILITIES = frozenset({"read", "level_0", "0", "subscriber"})
# ask who the user is or what they may do
CHECKS = frozenset("current_user_can current_user_can_for_blog user_can author_can is_super_admin is_user_logged_in"
                   .split())
# Functions that only register something, give out fixed or stored text or say what kind of request this is: none
# reads what the client sends by itself, and none constructs or calls what it is given (`register_widget` does, and
# `load_textdomain` includes a file: they are not here). Most apply hooks, see HOOKS_APPLIED. Each file is at
# https://github.com/WordPress/WordPress/blob/1cc718d5702d15c60c1fe71808039e1209055ebe/<file>
_REGISTERING = {
    "wp-includes/plugin.php": "add_action add_filter remove_action remove_filter has_action has_filter "
                              "register_activation_hook register_deactivation_hook register_uninstall_hook "
                              "plugin_basename plugin_dir_path plugin_dir_url",
    "wp-includes/post.php": "register_post_type register_post_status register_post_meta",
    "wp-includes/taxonomy.php": "register_taxonomy register_taxonomy_for_object_type register_term_meta",
    "wp-includes/meta.php": "register_meta",
    "wp-includes/shortcodes.php": "add_shortcode remove_shortcode",
    "wp-includes/l10n.php": "load_plugin_textdomain load_theme_textdomain __ _e _x _ex _n esc_html__ "
                            "esc_attr__ esc_html_e esc_attr_e esc_html_x esc_attr_x",
    "wp-includes/formatting.php": "esc_html esc_attr esc_url",
    "wp-includes/functions.wp-scripts.php": "wp_register_script wp_enqueue_script wp_localize_script "
                                            "wp_add_inline_script wp_set_script_translations",
    "wp-includes/functions.wp-styles.php": "wp_register_style wp_enqueue_style wp_add_inline_style",
    "wp-includes/blocks.php": "register_block_type register_block_type_from_metadata register_block_style",
    "wp-includes/widgets.php": "register_sidebar",
    "wp-includes/theme.php": "add_theme_support",
    "wp-includes/media.php": "add_image_size",
    "wp-includes/rewrite.php": "add_rewrite_rule add_rewrite_tag add_rewrite_endpoint flush_rewrite_rules",
    "wp-includes/nav-menu.php": "register_nav_menu register_nav_menus",
    "wp-includes/rest-api.php": "register_rest_route register_rest_field",
    "wp-includes/option.php": "register_setting get_option get_transient",
    "wp-includes/link-template.php": "plugins_url admin_url",
    "wp-includes/load.php": "is_admin is_multisite wp_doing_ajax wp_doing_cron",
}
REGISTER_FILES = tuple(_REGISTERING)
REGISTERS = frozenset(name for names in _REGISTERING.values() for name in names.split())
# The hooks, `*` for a computed part, that the functions above can apply, read from their bodies and from what they
# call in the same files: the project's callback on one of them runs at once. register_rest_route also starts the REST
# server, which does `rest_api_init` (wp-includes/rest-api.php, rest_get_server).
_HOOKS_APPLIED = """
*_*_rss *_edit_pre *_pre *_rewrite_rules *_save_pre add_option add_option_* add_site_option add_site_option_*
added_option admin_url alloptions attribute_escape author_rewrite_rules block_type_metadata
block_type_metadata_settings clean_taxonomy_cache clean_term_cache clean_url comments_rewrite_rules content_url
create_* create_term created_* created_term current_theme_supports-* date_rewrite_rules default_*_metadata
default_option_* default_site_option_* delete_option delete_option_* delete_site_option delete_site_option_*
deleted_option deprecated_argument_run deprecated_argument_trigger_error deprecated_function_run
deprecated_function_trigger_error deprecated_hook_run deprecated_hook_trigger_error determine_locale
doing_it_wrong_run doing_it_wrong_trigger_error edit_* edit_*_* edit_post_* edit_term edit_term_*
edit_term_taxonomy edit_terms edited_* edited_term edited_term_taxonomy edited_terms esc_html esc_textarea
expiration_of_site_transient_* flush_rewrite_rules_hard format_to_edit generate_rewrite_rules get_* get_*_metadata
get_available_languages get_main_network_id get_post_status get_term get_terms gettext gettext_*
gettext_with_context gettext_with_context_* home_url includes_url is_email is_post_status_viewable
is_post_type_viewable is_protected_meta is_wp_error_instance js_escape kses_allowed_protocols lang_dir_for_domain
load_textdomain load_textdomain_mofile load_translation_file locale ngettext ngettext_* number_format_i18n option_*
override_load_textdomain page_rewrite_rules plugins_url post_* post_rewrite_rules pre_* pre_*_*
pre_add_site_option_* pre_cache_alloptions pre_category_nicename pre_delete_site_option_* pre_determine_locale
pre_get_language_files_from_path pre_insert_term pre_load_textdomain pre_option pre_option_* pre_post_*
pre_set_site_transient_* pre_site_option pre_site_option_* pre_site_transient_* pre_term_* pre_transient_*
pre_update_option pre_update_option_* pre_update_site_option_* pre_wp_load_alloptions random_rewrite_rules
register_meta_args register_setting register_setting_args register_sidebar register_sidebar_defaults
registered_post_type registered_post_type_* registered_taxonomy registered_taxonomy_*
registered_taxonomy_for_object_type rest_jsonp_enabled rewrite_rules_array root_rewrite_rules sanitize_email
sanitize_key sanitize_locale_name sanitize_option_* sanitize_text_field sanitize_textarea_field sanitize_title
saved_* saved_term search_rewrite_rules set_site_transient set_site_transient_* set_url_scheme
setted_site_transient site_option_* site_transient_* site_url split_shared_term stylesheet stylesheet_directory
stylesheet_directory_uri tag_rewrite_rules template template_directory template_directory_uri term_* term_*_rss
term_exists_default_query_args term_id_filter theme_file_uri theme_root theme_root_uri transient_*
translation_file_format update_*_metadata_cache update_option update_option_* update_site_option
update_site_option_* updated_option wp_autoload_values_to_autoload wp_cache_set_last_changed
wp_cache_themes_persistently wp_default_autoload_value wp_die_ajax_handler wp_die_handler wp_die_json_handler
wp_die_jsonp_handler wp_die_xml_handler wp_die_xmlrpc_handler wp_doing_ajax wp_doing_cron wp_insert_term_data
wp_insert_term_duplicate_term_check wp_parse_str wp_rest_server_class wp_sprintf wp_trigger_error_always_run
wp_trigger_error_run wp_trigger_error_trigger_error wp_unique_term_slug wp_unique_term_slug_is_bad_slug
wp_update_term_data wp_update_term_parent
""".split()
HOOKS_APPLIED = re.compile("|".join(re.escape(h).replace(r"\*", ".*") for h in _HOOKS_APPLIED))
HOOK_STARTS = tuple({h.split("*")[0] for h in _HOOKS_APPLIED})
# of the functions above, those that apply no hook at all
APPLY_NOTHING = frozenset("""
    add_action add_filter add_image_size add_rewrite_endpoint add_rewrite_tag has_action has_filter is_admin
    is_multisite plugin_basename plugin_dir_path register_activation_hook register_deactivation_hook remove_action
    remove_filter remove_shortcode""".split())
# these hand out what the client sent
REQUEST_READERS = frozenset("""
    filter_input filter_input_array filter_has_var getenv apache_getenv getallheaders apache_request_headers
    get_query_var get_search_query wp_get_referer wp_get_raw_referer check_admin_referer check_ajax_referer""".split())
# functions of PHP that run a function they are given, later or at once: where it stands in the arguments
RUNNERS = {"ob_start": 0, "register_shutdown_function": 0, "register_tick_function": 0, "set_error_handler": 0,
           "set_exception_handler": 0, "spl_autoload_register": 0, "header_register_callback": 0}
# functions of PHP by which a value comes from anywhere
FROM_ANYWHERE = PHP_UNKNOWN | {"constant", "get_defined_vars", "get_defined_constants", "preg_replace_callback_array"}
# variables of WordPress that say who the user is (wp-includes/pluggable.php, wp_set_current_user, and
# wp-includes/user.php, setup_userdata)
USER_GLOBALS = frozenset("current_user userdata user_id user_level user_login user_ID".split())
SQL_CHANGE = re.compile(r"\s*(?:update|delete|truncate|drop|alter)\b", re.I)
SQL_ADD = re.compile(r"\s*(?:insert|replace|create)\b", re.I)
SQL_READ = re.compile(r"\s*(?:select|show|describe|explain)\b", re.I)

# translation and escaping: constant text stays constant text
TEXT = frozenset("__ _x _n esc_html__ esc_attr__ esc_html_x esc_attr_x esc_html esc_attr esc_url _e esc_html_e".split())
# only reshape what they are given; a result of one of these is no result of a check
SHAPES = frozenset("""
    absint intval floatval boolval strval trim ltrim rtrim strtolower strtoupper wp_unslash stripslashes
    stripslashes_deep basename urldecode rawurldecode explode implode strlen count substr str_replace preg_replace
    wp_kses wp_kses_post wp_strip_all_tags strip_tags htmlspecialchars isset empty esc_attr
    esc_html esc_url esc_url_raw esc_sql""".split())
# functions that print as they are called; so do those that begin with "the_" or are esc_*_e
OUTPUT = frozenset("""
    _e _ex printf print_r var_dump wp_nonce_field settings_fields do_settings_sections submit_button settings_errors
    wp_dropdown_pages wp_dropdown_categories wp_editor selected checked disabled get_header get_footer get_sidebar
    get_template_part""".split())
