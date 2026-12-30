<?php
$id = (int) ($_GET['id'] ?? 0);
$label = $_GET['label'] ?? '';
$config = ['label' => $label, 'id' => $id];
?>
<script>
    var id = <?= $id ?>;
    var config = <?= json_encode($config, JSON_HEX_TAG) ?>;
    var label = "<?= $label ?>";
    // a ?> in a line comment ends the PHP block, not the script
    if (id < 1) { document.title = '</p>'; }
</script>
<style>
    .box { width: <?= $id ?>px; }
</style>
<script type="text/template"><p><?= htmlspecialchars($label) ?></p></script>
