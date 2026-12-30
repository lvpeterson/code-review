<?php
class Half
{
    public function save($db)
    {
        $name = $_POST['name'];
        mysqli_query($db, "UPDATE t SET n = '$name'");
