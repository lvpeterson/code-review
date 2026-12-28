<?php
$who = $_POST['who'] ?? '';
$safe = htmlspecialchars($who);

echo <<<HTML
<div class="note">
    <p>Dear {$who},</p>
    <p data-name="{$safe}">your order is on its way, $safe.</p>
</div>
HTML;

echo <<<'TEXT'
<p>{$who} is printed as it is written here.</p>
TEXT;
