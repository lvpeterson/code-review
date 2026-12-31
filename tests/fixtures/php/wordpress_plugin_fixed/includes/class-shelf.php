<?php

class Note_Shelf {
    public function __construct() {
        add_action('wp_ajax_shelf_clear', array($this, 'clear'));
        add_action('wp_ajax_shelf_title', [$this, 'title']);
        add_action('admin_post_shelf_export', [__CLASS__, 'export']);
        add_action('admin_init', [$this, 'maybe_reset']);
        add_action('rest_api_init', [$this, 'routes']);
        add_action('admin_menu', [$this, 'menu']);
        add_shortcode('shelf', [$this, 'render']);
    }

    public function clear() {
        check_ajax_referer('shelf');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(null, 403);
        }
        delete_option('shelf_notes');
        wp_send_json_success();
    }

    public function title() {
        if (!current_user_can('manage_options')) {
            wp_die('Not allowed');
        }
        update_option('shelf_title', sanitize_text_field(wp_unslash($_POST['title'])));
        wp_send_json_success();
    }

    public static function export() {
        if (!current_user_can('edit_posts')) {
            return;
        }
        echo esc_html(get_option('shelf_notes'));
    }

    public function maybe_reset() {
        if (!isset($_GET['shelf_reset'])) {
            return;
        }
        if (!current_user_can('manage_options')) {
            return;
        }
        update_option('shelf_notes', array());
    }

    public function routes() {
        register_rest_route('shelf/v1', '/notes/(?P<id>\d+)', array(
            array(
                'methods' => WP_REST_Server::READABLE,
                'callback' => [$this, 'read'],
                'permission_callback' => '__return_true',
            ),
            array(
                'methods' => WP_REST_Server::DELETABLE,
                'callback' => [$this, 'remove'],
                'permission_callback' => [$this, 'can_remove'],
            ),
        ));
    }

    public function read($request) {
        return get_post($request['id']);
    }

    public function can_remove() {
        return current_user_can('delete_others_posts');
    }

    public function remove($request) {
        wp_delete_post((int) $request->get_param('id'), true);
        return array('ok' => true);
    }

    public function menu() {
        add_options_page('Shelf', 'Shelf', 'manage_options', 'shelf', [$this, 'settings']);
    }

    public function settings() {
        if (isset($_POST['title'])) {
            check_admin_referer('shelf');
            update_option('shelf_title', sanitize_text_field(wp_unslash($_POST['title'])));
        }
        echo '<form method="post"><input name="title"></form>';
    }

    public function render($atts) {
        return '<h2>' . esc_html(get_option('shelf_title')) . '</h2>';
    }
}
