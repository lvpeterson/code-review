<?php
require __DIR__ . '/../includes/db.php';
require __DIR__ . '/../includes/html.php';
session_start();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $query = db()->prepare('SELECT id, password_hash FROM users WHERE email = ?');
    $query->execute([$email]);
    $user = $query->fetch();
    if ($user && password_verify($password, $user['password_hash'])) {
        session_regenerate_id(true);
        $_SESSION['user_id'] = $user['id'];
        header('Location: /index.php');
        exit;
    }
    error_log('Failed login attempt');
    $error = 'Wrong address or password.';
}
$title = 'Sign in';
include __DIR__ . '/../templates/header.php';
?>
<form method="post">
    <p class="error"><?= e($error) ?></p>
    <input type="email" name="email" value="<?= e($_POST['email'] ?? '') ?>">
    <input type="password" name="password">
    <button>Sign in</button>
</form>
<?php include __DIR__ . '/../templates/footer.php'; ?>
