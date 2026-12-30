<?php
require __DIR__ . '/../includes/db.php';

$account = (int) ($_GET['account'] ?? 0);
$found = mysqli_query(db(), 'SELECT reset_token FROM users WHERE id = ' . $account);
$user = mysqli_fetch_assoc($found);
if ($user && $_POST['token'] == $user['reset_token']) {
    $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
    mysqli_query(db(), "UPDATE users SET password_hash = '$hash' WHERE id = $account");
    echo '<p>Password changed.</p>';
}
