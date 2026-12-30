<?php
function make_thumbnail($source, $width)
{
    $width = max(16, min(1024, (int) $width));
    exec('convert ' . escapeshellarg($source) . ' -resize ' . $width . ' ' . escapeshellarg($source . '.thumb.png'));
}

function product_report($name)
{
    $reports = [
        'products' => 'SELECT COUNT(*) FROM products',
        'sold_out' => 'SELECT COUNT(*) FROM products WHERE stock = 0',
    ];
    return $reports[$name] ?? $reports['products'];
}
