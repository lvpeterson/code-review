<?php
function make_thumbnail($source, $width)
{
    exec('convert ' . escapeshellarg($source) . ' -resize ' . $width . ' ' . escapeshellarg($source . '.thumb.png'));
}

function run_report($report)
{
    return $report();
}
