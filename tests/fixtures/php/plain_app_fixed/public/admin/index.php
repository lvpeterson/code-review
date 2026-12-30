<?php
require __DIR__ . '/../../includes/auth.php';
require_login();
require __DIR__ . '/../../includes/db.php';

if (isset($_POST['remove'])) {
    $delete = db()->prepare('DELETE FROM users WHERE id = ?');
    $delete->execute([(int) $_POST['remove']]);
}
echo '<form method="post"><input name="remove"><button>Remove user</button></form>';
