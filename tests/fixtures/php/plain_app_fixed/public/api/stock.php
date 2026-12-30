<?php
require __DIR__ . '/../../includes/auth.php';
require_login();
require __DIR__ . '/../../includes/db.php';
require __DIR__ . '/../../includes/api_client.php';

header('Content-Type: application/json');
$levels = stock_fetch($_GET['warehouse'] ?? 'main');
$update = db()->prepare('UPDATE products SET stock = ? WHERE sku = ?');
foreach ($levels as $level) {
    $update->execute([(int) $level['count'], $level['sku']]);
}
echo json_encode(['updated' => count($levels)]);
