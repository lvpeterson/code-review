<?php
// An unfinished page: the second function has a syntax error.
function first($db)
{
    mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $_GET['id']);
}

function second($db)
{
    $sql = 'SELECT ' . ;
    mysqli_query($db, $sql . $_GET['c']);
}

echo $_GET['q'];
