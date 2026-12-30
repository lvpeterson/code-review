package com.example;

public class Quoting {
    public static String quote(String value) {
        return "'" + value.replace("'", "''") + "'";
    }
}
