<?php
function stock_fetch($address)
{
    $curl = curl_init($address);
    curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($curl, CURLOPT_TIMEOUT, 5);
    $body = curl_exec($curl);
    curl_close($curl);
    return json_decode($body, true);
}
