<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../config.php';

$manual = basename($_GET['file'] ?? 'index.pdf');
$path = MANUAL_DIR . '/' . $manual;
if (pathinfo($manual, PATHINFO_EXTENSION) !== 'pdf' || !is_file($path)) {
    http_response_code(404);
    exit;
}
header('Content-Type: application/pdf');
header('Content-Disposition: attachment; filename="' . $manual . '"');
readfile($path);
