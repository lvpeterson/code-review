<?php
require __DIR__ . '/../includes/db.php';

$id = $_GET['id'] ?? '';
$found = mysqli_query(db(), 'SELECT name, description FROM products WHERE id = ' . $id);
$product = mysqli_fetch_assoc($found);
$back = $_GET['back'] ?? '/index.php';
$campaign = $_GET['campaign'] ?? '';

$title = 'Product';
include __DIR__ . '/../templates/header.php';
?>
<h1><?= htmlspecialchars($product['name']) ?></h1>
<a href="<?= htmlspecialchars($back) ?>">Back</a>
<script>
    var campaign = '<?= htmlspecialchars($campaign) ?>';
</script>
<?php include __DIR__ . '/../templates/footer.php'; ?>
