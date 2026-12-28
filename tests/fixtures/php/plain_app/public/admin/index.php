<?php
require __DIR__ . '/../../includes/db.php';
session_start();
if (!isset($_SESSION['user_id'])) {
    header('Location: /login.php');
}

if (isset($_POST['remove'])) {
    $remove = (int) $_POST['remove'];
    mysqli_query(db(), 'DELETE FROM users WHERE id = ' . $remove);
}
echo '<form method="post"><input name="remove"><button>Remove user</button></form>';
