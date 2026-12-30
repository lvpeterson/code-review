<? $name = $_GET['name']; ?>
<p><?= $name ?></p>
<? if ($name): ?>
<a href="profile.php?name=<?= urlencode($name) ?>">Profile</a>
<a onclick="greet('<?= htmlspecialchars($name) ?>')">Greet</a>
<? endif ?>
