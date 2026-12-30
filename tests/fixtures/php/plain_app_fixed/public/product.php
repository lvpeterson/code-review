<?php
require __DIR__ . '/../includes/db.php';
require __DIR__ . '/../includes/html.php';

$id = (int) ($_GET['id'] ?? 0);
$query = db()->prepare('SELECT name, description FROM products WHERE id = :id');
$query->execute(['id' => $id]);
$product = $query->fetch();
if (!$product) {
    http_response_code(404);
    exit('No such product.');
}
$back = $_GET['back'] ?? '';
if (!in_array($back, ['/index.php', '/search.php'], true)) {
    $back = '/index.php';
}
$campaign = $_GET['campaign'] ?? '';

$title = 'Product';
include __DIR__ . '/../templates/header.php';
?>
<h1><?= e($product['name']) ?></h1>
<p><?= nl2br(e($product['description'])) ?></p>
<a href="<?= e($back) ?>">Back</a>
<a href="/search.php?q=<?= urlencode($product['name']) ?>">Similar</a>
<script>
    var campaign = <?= json_encode($campaign, JSON_HEX_TAG) ?>;
</script>
<?php include __DIR__ . '/../templates/footer.php'; ?>
