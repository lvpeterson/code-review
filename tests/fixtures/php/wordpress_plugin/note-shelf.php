<?php
/**
 * Plugin Name: Note Shelf
 * Description: A small sample plugin with entry points that lack checks.
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once plugin_dir_path(__FILE__) . 'includes/class-shelf.php';

new Note_Shelf();
