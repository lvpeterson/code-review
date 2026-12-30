<?php
require __DIR__ . '/../../includes/auth.php';
require_login();
require __DIR__ . '/../../includes/db.php';
require __DIR__ . '/../../includes/tools.php';
require __DIR__ . '/../../vendor/autoload.php';

$report = $_GET['report'] ?? 'report_products';
echo '<p>' . htmlspecialchars((string) run_report($report)) . '</p>';

$person = $_GET['uid'] ?? '';
$directory = ldap_connect('ldap://directory.a.example');
ldap_search($directory, 'ou=people,dc=a,dc=example', "(uid=$person)");

$connection = \Doctrine\DBAL\DriverManager::getConnection(['driver' => 'mysqli']);
$column = $_GET['column'] ?? 'name';
$connection->createQueryBuilder()->select('name')->from('products')->orderBy($column);

$greeting = $_POST['greeting'] ?? 'Hello';
$twig = new \Twig\Environment(new \Twig\Loader\ArrayLoader());
$template = $twig->createTemplate($greeting);
echo $template->render([]);

if (isset($_FILES['feed'])) {
    $feed = new DOMDocument();
    $feed->loadXML(file_get_contents($_FILES['feed']['tmp_name']), LIBXML_NOENT);
}

$options = ['columns' => 3];
extract($_POST);

$panel = $_GET['panel'] ?? 'summary';
include __DIR__ . '/panels/' . $panel . '.php';
