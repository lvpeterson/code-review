<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../includes/db.php';

$saved = $_COOKIE['view'] ?? '';
$view = $saved ? unserialize(base64_decode($saved)) : [];

$sort = $_GET['sort'] ?? 'name';
$rows = mysqli_query(db(), 'SELECT id, name, price FROM products ORDER BY ' . $sort);

$title = 'Products';
include __DIR__ . '/../templates/header.php';
?>
<ul>
<?php foreach ($rows as $row): ?>
    <li><a href="product.php?id=<?= (int) $row['id'] ?>"><?= $row['name'] ?></a></li>
<?php endforeach; ?>
</ul>
<?php include __DIR__ . '/../templates/footer.php'; ?>
