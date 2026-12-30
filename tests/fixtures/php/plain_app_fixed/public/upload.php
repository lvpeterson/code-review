<?php
require __DIR__ . '/../includes/auth.php';
require_login();
require __DIR__ . '/../config.php';
require __DIR__ . '/../includes/tools.php';

$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['image'])) {
    $image = $_FILES['image'];
    $extension = strtolower(pathinfo($image['name'], PATHINFO_EXTENSION));
    $type = mime_content_type($image['tmp_name']);
    if (in_array($extension, ['png', 'jpg'], true) && in_array($type, ['image/png', 'image/jpeg'], true)) {
        $target = UPLOAD_DIR . '/' . bin2hex(random_bytes(16)) . '.' . $extension;
        move_uploaded_file($image['tmp_name'], $target);
        make_thumbnail($target, $_POST['width'] ?? 200);
        $message = 'Saved.';
    }
}
?>
<p><?= htmlspecialchars($message) ?></p>
<form method="post" enctype="multipart/form-data">
    <input type="file" name="image">
    <input type="number" name="width" value="200">
    <button>Upload</button>
</form>
