<?php
require_once __DIR__ . '/../config.php';

function stock_fetch($warehouse)
{
    $curl = curl_init(STOCK_API . '/levels?warehouse=' . urlencode($warehouse));
    curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($curl, CURLOPT_TIMEOUT, 5);
    $body = curl_exec($curl);
    curl_close($curl);
    $levels = json_decode((string) $body, true);
    return is_array($levels) ? $levels : [];
}
