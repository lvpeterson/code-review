<?php
require __DIR__ . '/../includes/db.php';
require __DIR__ . '/../includes/html.php';

$term = $_GET['q'] ?? '';
$highlight = $_GET['highlight'] ?? 'sale';
$pattern = '/' . preg_quote($highlight, '/') . '/i';

$query = db()->prepare('SELECT name FROM products WHERE name LIKE ?');
$query->execute(['%' . $term . '%']);

$title = 'Search: ' . $term;
include __DIR__ . '/../templates/header.php';
?>
<h1>Results for <?php echo e($term); ?></h1>
<?php while ($row = $query->fetch()): ?>
    <p<?php if (preg_match($pattern, $row['name'])): ?> class="hit"<?php endif; ?>><?= e($row['name']) ?></p>
<?php endwhile; ?>
<?php include __DIR__ . '/../templates/footer.php'; ?>
