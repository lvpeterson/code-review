<?php
require __DIR__ . '/../../includes/db.php';
require __DIR__ . '/../../includes/api_client.php';

header('Content-Type: application/json');
$source = $_GET['source'] ?? STOCK_API;
$levels = stock_fetch($source . '/levels');
foreach ($levels as $level) {
    mysqli_query(db(), "UPDATE products SET stock = 0 WHERE sku = '" . $level['sku'] . "'");
}
echo json_encode(['updated' => count($levels)]);
