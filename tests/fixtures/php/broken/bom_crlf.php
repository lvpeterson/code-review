<?php
$id = $_GET['id'];
mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $id);
