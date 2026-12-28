<?php
require __DIR__ . '/../../includes/auth.php';
require_login();
require __DIR__ . '/../../includes/db.php';
require __DIR__ . '/../../includes/html.php';
require __DIR__ . '/../../includes/tools.php';
require __DIR__ . '/../../vendor/autoload.php';

$report = $_GET['report'] ?? 'products';
echo '<p>' . (int) db()->query(product_report($report))->fetchColumn() . '</p>';

$person = $_GET['uid'] ?? '';
$directory = ldap_connect('ldap://directory.a.example');
$filter = '(uid=' . ldap_escape($person, '', LDAP_ESCAPE_FILTER) . ')';
ldap_search($directory, 'ou=people,dc=a,dc=example', $filter);

$connection = \Doctrine\DBAL\DriverManager::getConnection(['driver' => 'pdo_mysql']);
$column = in_array($_GET['column'] ?? '', ['name', 'price'], true) ? $_GET['column'] : 'name';
$connection->createQueryBuilder()->select('name')->from('products')->orderBy($column);

$greeting = $_POST['greeting'] ?? 'Hello';
$twig = new \Twig\Environment(new \Twig\Loader\ArrayLoader(['greeting' => '<p>{{ greeting }}</p>']));
echo $twig->render('greeting', ['greeting' => $greeting]);

if (isset($_FILES['feed'])) {
    $feed = new DOMDocument();
    $feed->loadXML(file_get_contents($_FILES['feed']['tmp_name']), LIBXML_NONET);
}

$columns = (int) ($_POST['columns'] ?? 3);

$panels = ['summary' => 'summary.php', 'stock' => 'stock.php'];
$panel = $_GET['panel'] ?? 'summary';
if (isset($panels[$panel])) {
    include __DIR__ . '/panels/' . $panels[$panel];
}
