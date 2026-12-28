<?php
require __DIR__ . '/../includes/db.php';

$account = filter_input(INPUT_GET, 'account', FILTER_VALIDATE_INT);
$token = (string) ($_POST['token'] ?? '');
$password = (string) ($_POST['password'] ?? '');

$query = db()->prepare('SELECT reset_token FROM users WHERE id = ?');
$query->execute([$account]);
$stored = (string) $query->fetchColumn();

if ($stored !== '' && hash_equals($stored, hash('sha256', $token)) && strlen($password) >= 12) {
    $update = db()->prepare('UPDATE users SET password_hash = ?, reset_token = NULL WHERE id = ?');
    $update->execute([password_hash($password, PASSWORD_DEFAULT), $account]);
    echo '<p>Password changed.</p>';
}
