<?php
require __DIR__ . '/../includes/db.php';
session_start();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = $_POST['email'] ?? '';
    $password = $_POST['password'] ?? '';
    $found = mysqli_query(db(), "SELECT id, password_hash FROM users WHERE email = '" . $email . "'");
    $user = mysqli_fetch_assoc($found);
    if ($user && password_verify($password, $user['password_hash'])) {
        session_regenerate_id(true);
        $_SESSION['user_id'] = $user['id'];
        $next = $_GET['next'] ?? '/index.php';
        header('Location: ' . $next);
        exit;
    }
    error_log('Failed login for ' . $email);
    $error = 'Wrong address or password for ' . $email;
}
$title = 'Sign in';
include __DIR__ . '/../templates/header.php';
?>
<form method="post">
    <p class="error"><?= $error ?></p>
    <input type="email" name="email">
    <input type="password" name="password">
    <button>Sign in</button>
</form>
<?php include __DIR__ . '/../templates/footer.php'; ?>
