<?php
require_once __DIR__ . '/../config.php';

function db()
{
    static $link = null;
    if ($link === null) {
        $link = mysqli_connect(DB_HOST, DB_USER, DB_PASSWORD, 'shop');
    }
    return $link;
}
