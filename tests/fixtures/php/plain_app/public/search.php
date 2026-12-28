<?php
require __DIR__ . '/../includes/db.php';

$term = $_GET['q'] ?? '';
$pattern = $_GET['highlight'] ?? '/sale/i';
$found = mysqli_query(db(), "SELECT name FROM products WHERE name LIKE '%$term%'");

$title = 'Search: ' . $term;
include __DIR__ . '/../templates/header.php';
?>
<h1>Results for <?php echo $term; ?></h1>
<?php while ($row = mysqli_fetch_assoc($found)): ?>
    <?php if (preg_match($pattern, $row['name'])): ?>
        <p class="hit"><?= htmlspecialchars($row['name']) ?></p>
    <?php endif; ?>
<?php endwhile; ?>
<?php include __DIR__ . '/../templates/footer.php'; ?>
