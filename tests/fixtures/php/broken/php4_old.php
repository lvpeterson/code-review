<?php
class Guestbook {
    var $link;

    function Guestbook() {
        $this->link =& new Database();
    }

    function add() {
        global $HTTP_POST_VARS;
        $text = $HTTP_POST_VARS['text'];
        if (ereg('<', $text)) {
            list($text) = split('<', $text);
        }
        if ($text{0} != ' ') {
            mysql_query("INSERT INTO book (text) VALUES ('" . mysql_real_escape_string($text) . "')");
        }
        mysql_query("DELETE FROM book WHERE id = " . $HTTP_POST_VARS['old']);
        echo $text;
    }
}
