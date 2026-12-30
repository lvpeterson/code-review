<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../config.php';

$manual = $_GET['file'] ?? 'index.pdf';
header('Content-Type: application/octet-stream');
readfile(MANUAL_DIR . '/' . $manual);
