package com.example;

import io.javalin.Javalin;

public class Main {
    public static void main(String[] args) {
        Javalin.create().get("/hello", ctx -> ctx.result("hi")).start(8080);
    }
}
