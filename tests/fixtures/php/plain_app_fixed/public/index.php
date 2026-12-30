<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../includes/db.php';
require __DIR__ . '/../includes/html.php';

$saved = $_COOKIE['view'] ?? '';
$view = $saved ? json_decode(base64_decode($saved), true) : [];

$columns = ['name' => 'name', 'price' => 'price'];
$sort = $columns[$_GET['sort'] ?? 'name'] ?? 'name';
$rows = db()->query("SELECT id, name, price FROM products ORDER BY $sort")->fetchAll();

$title = 'Products';
include __DIR__ . '/../templates/header.php';
?>
<ul>
<?php foreach ($rows as $row): ?>
    <li><a href="product.php?id=<?= (int) $row['id'] ?>"><?= e($row['name']) ?></a></li>
<?php endforeach; ?>
</ul>
<?php include __DIR__ . '/../templates/footer.php'; ?>
