<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../includes/db.php';
require __DIR__ . '/../includes/tools.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $image = $_FILES['image'];
    $target = UPLOAD_DIR . '/' . $image['name'];
    if ($image['type'] === 'image/png') {
        move_uploaded_file($image['tmp_name'], $target);
        $width = $_POST['width'] ?? '200';
        make_thumbnail($target, $width);
        echo '<p>Saved.</p>';
    }
}
?>
<form method="post" enctype="multipart/form-data">
    <input type="file" name="image">
    <input type="number" name="width" value="200">
    <button>Upload</button>
</form>
