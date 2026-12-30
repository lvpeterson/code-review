package com.example;

public class Filters {
    public static String apply(String value) {
        return "name = '" + value.replace("'", "''") + "'";
    }
}
